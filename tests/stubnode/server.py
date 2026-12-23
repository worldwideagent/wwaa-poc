"""Recorded in-process Local Agent API v1 stub node for application and SDK tests.

Validates every inbound request and outbound response directly against the
committed OpenAPI snapshot, enforces strict JSON parsing (no duplicate keys,
no floats, no non-canonical numbers), imports nothing from ``protocol/``, and
scripts both payer and provider personas for Act 1 plus Act 2 royalty/allocation
reads.
"""

from __future__ import annotations

import copy
import hashlib
import json
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx

from tests.stubnode.act1 import (
    ACT1_ALEX_ACCOUNT,
    ACT1_ALLOCATION_DIGEST,
    ACT1_APP_SCHEMA_CID,
    ACT1_BOM_DIGEST,
    ACT1_BOND_REF,
    ACT1_DEFAULT_APP_TERMS,
    ACT1_DEFAULT_PROTOCOL_TERMS,
    ACT1_FINALITY_BASIS,
    ACT1_GENESIS_REVISION_DIGEST,
    ACT1_HOLD_PREVIEWS,
    ACT1_HOLD_PRIMARY_ID,
    ACT1_HOLD_SECONDARY_ID,
    ACT1_MANDATE_APPROVAL_DIGEST,
    ACT1_OBSERVATION_REQUEST_EPISODE_DIGEST,
    ACT1_OFFER_EPISODE_DIGEST,
    ACT1_OPENAPI_DIGEST,
    ACT1_OWNER_CONSOLE_BASE,
    ACT1_PAYER_NET_COST,
    ACT1_PRIMARY_BOND_LIEN_RELEASED,
    ACT1_PRIMARY_CARRY,
    ACT1_PRIMARY_DEMURRAGE,
    ACT1_PRIMARY_LOCKED,
    ACT1_PRIMARY_PRINCIPAL,
    ACT1_PRIMARY_REBATE,
    ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE,
    ACT1_QUOTE_EPISODE_DIGEST,
    ACT1_QUOTE_REQUEST_EPISODE_DIGEST,
    ACT1_RECEIPT_DIGEST,
    ACT1_REMAINING_AFTER_SETTLE,
    ACT1_REMAINING_WHILE_LOCKED,
    ACT1_SAM_ACCOUNT,
    ACT1_SEALED_EPISODE_DIGEST,
    ACT1_SEALED_ID,
    ACT1_SEALED_PLAINTEXT,
    ACT1_SEALED_REQUEST_EPISODE_DIGEST,
    ACT1_SECONDARY_CARRY,
    ACT1_SECONDARY_DEMURRAGE,
    ACT1_SECONDARY_LOCKED,
    ACT1_SECONDARY_PRINCIPAL,
    ACT1_SECONDARY_RETURNED,
    ACT1_SPENDABLE_AFTER_SETTLE,
    ACT1_SPENDABLE_WHILE_LOCKED,
    ACT1_TERM_CID,
    ACT1_TOTAL_LOCKED,
    ACT2_ALLOCATION_DIGEST,
    ACT2_COMMONS_DEMURRAGE,
    ACT2_ROYALTY_POLICY_DIGEST,
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    FRESH_ACCOUNT_BY_PERSONA,
    NAMED_PERSONAS,
    StubPersona,
    account_directory,
    act1_allocation,
    act1_bom_manifest,
    act1_pinned_aggregates,
    act2_allocation,
    act2_royalty_policy,
    fixture_digest,
    format_stub_display,
    mandate_summary_for,
    pinned_protocol_terms_view,
)
from tests.stubnode.validator import MatchedOperation, OpenApiValidator, SchemaValidationError

PROBLEM_MEDIA_TYPE = "application/problem+json"
MAX_SAFE_INT = 2**53 - 1
DEFAULT_SNAPSHOT_PATH = (
    Path(__file__).resolve().parents[2]
    / "sdk"
    / "wwaa_app_sdk"
    / "openapi"
    / "local_agent_api.v1.openapi.json"
)


_PAYLOAD_AMOUNT_KEYS = (
    "principal_amount",
    "locked_amount",
    "payee_amount",
    "demurrage",
    "rebate",
    "returned",
    "bond_lien_released",
    "breach_open",
    "breach_secured",
    "payer_net_cost",
    "max_total",
)

# No money is locked in these states. COVERAGE_BREACH is final too, but it is no successful end.
_CLOSED_HOLD_STATES = frozenset({"SETTLED", "RELEASED", "COVERAGE_BREACH"})

# Genesis ledger issuer (deploy/seed/seed.v1.json). Ledger-originated hold and
# receipt events use this sender, matching status.py.
_LEDGER_ISSUER = "ledger-sequencer"


def _act1_hold_amounts(hold_id: str | None = None) -> dict[str, str]:
    """Golden principal and locked amount for one Act 1 hold. Primary when the hold is unnamed."""
    if hold_id == ACT1_HOLD_SECONDARY_ID:
        principal, locked = ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED
    else:
        principal, locked = ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED
    return {"principal_amount": principal, "locked_amount": locked}


def _with_event_display_twins(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach ``<f>_display`` beside each top-level amount. Does not walk ``app_terms``."""
    out = copy.deepcopy(payload)
    asset_id = out.get("asset_id", FIXTURE_ASSET_ID)
    if not isinstance(asset_id, str):
        asset_id = FIXTURE_ASSET_ID
    for key in _PAYLOAD_AMOUNT_KEYS:
        amount = out.get(key)
        twin = f"{key}_display"
        if isinstance(amount, str) and twin not in out:
            out[twin] = format_stub_display(amount, asset_id)
    return out


class _StrictJsonError(ValueError):
    """Raised when raw JSON request bytes fail strict parsing."""


def _scan_strict_tokens(text: str) -> None:
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == '"':
            idx += 1
            while idx < length:
                c = text[idx]
                if c == '"':
                    idx += 1
                    break
                if c == "\\":
                    idx += 2
                    continue
                if ord(c) < 0x20:
                    raise _StrictJsonError("raw control character in string")
                idx += 1
            else:
                raise _StrictJsonError("unterminated string")
        elif ch == "-" or ch.isdigit():
            start = idx
            if text[idx] == "-":
                idx += 1
                if idx >= length or not text[idx].isdigit():
                    raise _StrictJsonError("invalid JSON number")
            if text[idx] == "0":
                idx += 1
                if idx < length and text[idx].isdigit():
                    raise _StrictJsonError("leading zero in JSON number")
            else:
                while idx < length and text[idx].isdigit():
                    idx += 1
            if idx < length and text[idx] in ".eE":
                raise _StrictJsonError("JSON numbers must be integers")
            if text[start:idx] == "-0":
                raise _StrictJsonError("negative zero is not canonical")
        else:
            idx += 1


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise _StrictJsonError(f"duplicate key {key!r}")
        out[key] = val
    return out


def _reject_float(_val: str) -> Any:
    raise _StrictJsonError("JSON numbers must be integers")


def _reject_constant(name: str) -> Any:
    raise _StrictJsonError(f"JSON constant {name} is not allowed")


def _check_safe_values(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise _StrictJsonError("JSON depth cap exceeded")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value > MAX_SAFE_INT or value < -MAX_SAFE_INT:
            raise _StrictJsonError("JSON integer outside RFC 8785 safe range")
        return
    if isinstance(value, str):
        for ch in value:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise _StrictJsonError("lone surrogate in string")
        return
    if isinstance(value, list):
        for item in value:
            _check_safe_values(item, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _check_safe_values(k, depth + 1)
            _check_safe_values(v, depth + 1)
        return
    raise _StrictJsonError(f"unsupported JSON type {type(value).__name__}")


def _parse_strict_json(raw_bytes: bytes) -> Any:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _StrictJsonError("body is not valid UTF-8") from exc
    _scan_strict_tokens(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except _StrictJsonError:
        raise
    except ValueError as exc:
        raise _StrictJsonError(f"malformed JSON: {exc}") from exc
    _check_safe_values(parsed)
    return parsed


@dataclass(frozen=True)
class StubToken:
    """One bearer token recognised by the stub node."""

    token: str
    app_id: str
    capabilities: tuple[str, ...]
    account_id: str = ACT1_SAM_ACCOUNT
    node_id: str = "sam-node"


@dataclass(frozen=True)
class InjectedProblem:
    """One-shot or persistent problem+json error injected for testing."""

    status: int
    code: str
    detail: str
    title: str | None = None
    reason_codes: tuple[str, ...] = ()
    operation_id: str | None = None
    retryable: bool = False
    evidence_ref: str | None = None
    once: bool = True


class StubTransport(httpx.BaseTransport):
    """Synchronous ``httpx.BaseTransport`` dispatching directly into ``StubNode``."""

    def __init__(self, node: StubNode) -> None:
        self._node = node

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._node.handle_httpx_request(request)


def _resolve_persona(
    persona: str | StubPersona,
    *,
    account_id: str | None,
    node_id: str | None,
    mandate_actions: Sequence[str] | None,
) -> StubPersona:
    if isinstance(persona, StubPersona):
        base = persona
    else:
        if persona not in NAMED_PERSONAS:
            raise ValueError(f"unknown stub persona {persona!r}; expected one of {sorted(NAMED_PERSONAS)}")
        base = NAMED_PERSONAS[persona]
    updates: dict[str, Any] = {}
    if account_id is not None:
        updates["account_id"] = account_id
    if node_id is not None:
        updates["node_id"] = node_id
    if mandate_actions is not None:
        updates["allowed_actions"] = tuple(mandate_actions)
    return replace(base, **updates) if updates else base


class StubNode:
    """In-process, snapshot-validated Local Agent API v1 stub node.

    Defaults to the ``payer`` persona (Sam) so existing tests pass unchanged;
    supports ``persona="provider"`` (Alex) and ``persona="publisher"`` (Maya)
    or a custom ``StubPersona``.
    """

    def __init__(
        self,
        *,
        snapshot_path: Path | None = None,
        tokens: list[StubToken] | None = None,
        simulate_lost_ack: bool = True,
        persona: str | StubPersona = "payer",
        account_id: str | None = None,
        node_id: str | None = None,
        mandate_actions: Sequence[str] | None = None,
        start_mode: str = "legacy",
    ) -> None:
        path = snapshot_path or DEFAULT_SNAPSHOT_PATH
        self.validator = OpenApiValidator.from_file(path)
        self.simulate_lost_ack = simulate_lost_ack
        if start_mode not in {"legacy", "fresh"}:
            raise ValueError(f"unknown stub start_mode {start_mode!r}; expected 'legacy' or 'fresh'")
        self._fresh = start_mode == "fresh"
        self.persona = _resolve_persona(
            persona,
            account_id=account_id,
            node_id=node_id,
            mandate_actions=mandate_actions,
        )
        if self._fresh:
            fresh_account, fresh_node = FRESH_ACCOUNT_BY_PERSONA[self.persona.name]
            self.persona = replace(self.persona, account_id=fresh_account, node_id=fresh_node)

        self._account_id = self.persona.account_id
        self._node_id = self.persona.node_id

        default_tokens = [
            StubToken(
                token="stub-token-full",
                app_id=f"{self.persona.name}-app",
                capabilities=("read", "draft", "ingest", "sealed.open"),
                account_id=self._account_id,
                node_id=self._node_id,
            ),
            StubToken(
                token="stub-token-readonly",
                app_id="readonly-app",
                capabilities=("read",),
                account_id=self._account_id,
                node_id=self._node_id,
            ),
            StubToken(
                token="stub-token-no-sealed",
                app_id="no-sealed-app",
                capabilities=("read", "draft", "ingest"),
                account_id=self._account_id,
                node_id=self._node_id,
            ),
        ]
        self._tokens: dict[str, StubToken] = {t.token: t for t in (tokens or default_tokens)}
        self.token = tokens[0].token if tokens else default_tokens[0].token

        self._policy_epoch = "1"
        self._watermark = "1"

        self._seq = 0
        self._op_counter = 0
        self._digest_counter = 0x70
        self._events: list[dict[str, Any]] = []
        self._idempotency: dict[tuple[str, str, str], tuple[str, int, dict[str, Any], dict[str, str]]] = {}
        self._injected_errors: dict[str, InjectedProblem] = {}
        self._forced_draft_decisions: list[dict[str, Any]] = []

        if self._fresh:
            self._mandates = []
            self._budget = None
        else:
            self._mandates = [mandate_summary_for(self.persona)]
            self._budget = self._budget_row(
                self.persona.budget_authority_id,
                FIXTURE_ASSET_ID,
                self.persona.budget_limit,
            )
        self._balances: list[dict[str, Any]] = [
            {
                "account_ref": f"spendable:{self._account_id}",
                "kind": "spendable",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "booked": self.persona.initial_spendable,
                "booked_display": format_stub_display(self.persona.initial_spendable),
                "ref_epoch": "0",
                "live": self.persona.initial_spendable,
                "live_display": format_stub_display(self.persona.initial_spendable),
            }
        ]
        if self.persona.bond_free is not None:
            self._balances.append(
                {
                    "account_ref": f"bond_free:{self._account_id}",
                    "kind": "bond_free",
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "booked": self.persona.bond_free,
                    "booked_display": format_stub_display(self.persona.bond_free),
                    "ref_epoch": "0",
                    "live": self.persona.bond_free,
                    "live_display": format_stub_display(self.persona.bond_free),
                }
            )
        self._holds: list[dict[str, Any]] = []
        self._terms: dict[str, dict[str, Any]] = {}
        self._term_sources: dict[str, dict[str, Any]] = {}
        self._accepted_term_cids: set[str] = set()
        self._linked: dict[str, StubNode] = {}
        self._pending_mandates: dict[str, dict[str, Any]] = {}
        self._lost_ack_armed = False
        self._app_schemas: dict[str, dict[str, Any]] = {
            ACT1_APP_SCHEMA_CID: {"type": "object", "title": "OpenStayAppTerms"},
        }
        self._operations: dict[str, dict[str, Any]] = {}
        self._approvals: dict[str, dict[str, Any]] = {}
        self._revisions: dict[str, dict[str, Any]] = {}
        self._promotion_proposals: dict[str, dict[str, Any]] = {}
        self._boms: dict[str, dict[str, Any]] = {ACT1_BOM_DIGEST: act1_bom_manifest()}
        self._royalty_policies: dict[str, dict[str, Any]] = {
            ACT2_ROYALTY_POLICY_DIGEST: act2_royalty_policy(),
        }
        self._allocations: dict[str, dict[str, Any]] = {
            ACT1_ALLOCATION_DIGEST: act1_allocation(),
            ACT2_ALLOCATION_DIGEST: act2_allocation(),
        }
        self._sealed: dict[str, dict[str, Any]] = {}
        self._bundles: dict[str, dict[str, Any]] = {}
        self._bundle_import_ids: list[str] = []
        self._lost_ack_pending_op_id: str | None = None
        self.request_log: list[tuple[str, str, int]] = []
        self.draft_delay_s = 0.0
        self._observations: dict[tuple[str, str], dict[str, Any]] = {}
        self._term_parties: dict[str, dict[str, str | None]] = {}
        self._receipts_emitted: set[str] = set()
        self._open_hold_notified: set[str] = set()
        self._pay_operation_ids: dict[str, str] = {}

        self._seed_act1_state()

    def _seed_act1_state(self) -> None:
        if self._fresh:
            return
        self._terms[ACT1_TERM_CID] = {
            "term_cid": ACT1_TERM_CID,
            "hash_suite": "shake256-512",
            "protocol_terms": pinned_protocol_terms_view(ACT1_DEFAULT_PROTOCOL_TERMS),
            "app_terms": copy.deepcopy(ACT1_DEFAULT_APP_TERMS),
            "all_in_total": {
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "amount": ACT1_TOTAL_LOCKED,
                "amount_display": format_stub_display(ACT1_TOTAL_LOCKED),
            },
            "hold_previews": copy.deepcopy(ACT1_HOLD_PREVIEWS),
            "signed": True,
            **act1_pinned_aggregates(),
        }
        self._revisions[ACT1_GENESIS_REVISION_DIGEST] = {
            "revision_digest": ACT1_GENESIS_REVISION_DIGEST,
            "object_id": "proc-genesis-seed",
            "spine_class": "PROCEDURES",
            "compartment": "PRIVATE",
            "purpose": "poc:genesis",
            "author_principal": self._account_id,
            "status": "GENESIS_SEEDED",
            "source_label": "node:verified_local",
            "license_digest": None,
            "supersedes": None,
            "valid_from": "0",
            "valid_to": None,
            "observed_at": "0",
            "recorded_at": "0",
            "payload_digest": fixture_digest(0x67),
            "payload": {},
        }
        self._approvals[ACT1_MANDATE_APPROVAL_DIGEST] = {
            "approval_request_digest": ACT1_MANDATE_APPROVAL_DIGEST,
            "kind": "MANDATE_ISSUE",
            "url": f"{ACT1_OWNER_CONSOLE_BASE}/approve/{ACT1_MANDATE_APPROVAL_DIGEST}",
            "account_id": self._account_id,
            "node_id": self._node_id,
            "expires_at": "168",
            "status": "APPROVED",
        }
        self._revisions[ACT1_OFFER_EPISODE_DIGEST] = {
            "revision_digest": ACT1_OFFER_EPISODE_DIGEST,
            "object_id": "offer-alex-flat-1",
            "spine_class": "EPISODES",
            "compartment": "MESH",
            "purpose": "openstay:discover",
            "author_principal": ACT1_ALEX_ACCOUNT,
            "status": "CAPTURED",
            "source_label": "mesh:external_unverified",
            "license_digest": None,
            "supersedes": None,
            "valid_from": "0",
            "valid_to": "168",
            "observed_at": "1",
            "recorded_at": "1",
            "payload_digest": fixture_digest(0x33),
            "payload": copy.deepcopy(ACT1_DEFAULT_APP_TERMS["body"]),
        }
        self._revisions[ACT1_QUOTE_EPISODE_DIGEST] = {
            "revision_digest": ACT1_QUOTE_EPISODE_DIGEST,
            "object_id": "quote-act1-1",
            "spine_class": "EPISODES",
            "compartment": "MESH",
            "purpose": "openstay:quote",
            "author_principal": ACT1_ALEX_ACCOUNT,
            "status": "CAPTURED",
            "source_label": "mesh:external_unverified",
            "license_digest": None,
            "supersedes": None,
            "valid_from": "0",
            "valid_to": "168",
            "observed_at": "1",
            "recorded_at": "1",
            "payload_digest": ACT1_TERM_CID,
            "payload": {"term_cid": ACT1_TERM_CID, "all_in_total": ACT1_TOTAL_LOCKED},
        }
        self._sealed[ACT1_SEALED_ID] = {
            "sealed_id": ACT1_SEALED_ID,
            "term_cid": ACT1_TERM_CID,
            "sender_authority_id": ACT1_ALEX_ACCOUNT,
            "episode_digest": ACT1_SEALED_EPISODE_DIGEST,
            "plaintext": copy.deepcopy(ACT1_SEALED_PLAINTEXT),
        }
        if self.persona.name == "provider":
            self.push_event(
                "request.quote",
                operation_id="op-act1-quote-req",
                episode_id=ACT1_QUOTE_REQUEST_EPISODE_DIGEST,
                sender_authority_id=ACT1_SAM_ACCOUNT,
                deadline="168",
                payload={
                    "requester_authority_id": ACT1_SAM_ACCOUNT,
                    "app_terms": copy.deepcopy(ACT1_DEFAULT_APP_TERMS),
                },
            )

    def link_peer(self, other: StubNode) -> None:
        """Test-only: deliver border recordings from this node to ``other`` and back."""
        self._linked[other._account_id] = other
        other._linked[self._account_id] = self

    def arm_lost_ack(self) -> None:
        """Test-only: the next dispatched draft of any kind loses its acknowledgement."""
        self._lost_ack_armed = True

    def approve_mandate_request(self, approval_request_digest: str | None = None) -> str:
        """Test-only: record an owner-console approval of a PENDING mandate request."""
        if approval_request_digest is None:
            pending = [
                digest for digest, handoff in self._approvals.items() if handoff["status"] == "PENDING"
            ]
            if not pending:
                raise RuntimeError("no PENDING mandate request to approve")
            approval_request_digest = pending[-1]
        handoff = self._approvals[approval_request_digest]
        body = self._pending_mandates[approval_request_digest]
        handoff["status"] = "APPROVED"
        limit_row = body["per_asset_limits"][0]
        limit = limit_row["max_amount"]
        asset_id = limit_row["asset_id"]
        authority = body.get("budget_authority_id") or self.persona.budget_authority_id
        summary = mandate_summary_for(self.persona)
        summary["allowed_actions"] = list(body["allowed_actions"])
        summary["recipient_rules"] = list(body["recipient_rules"])
        summary["purpose_rules"] = list(body["purpose_rules"])
        summary["data_scope"] = list(body["data_scope"])
        summary["expires_at"] = body["expires_at"]
        summary["budget_authority_id"] = authority
        summary["per_asset_limits"] = [
            {
                "asset_id": item["asset_id"],
                "max_amount": item["max_amount"],
                "max_amount_display": format_stub_display(item["max_amount"], item["asset_id"]),
            }
            for item in body["per_asset_limits"]
        ]
        summary["per_action_limits"] = [
            {
                **item,
                "max_amount_display": format_stub_display(item["max_amount"], item["asset_id"]),
            }
            for item in body.get("per_action_limits", [])
        ]
        self._mandates = [summary]
        self._budget = self._budget_row(authority, asset_id, limit)
        return approval_request_digest

    @staticmethod
    def _budget_row(authority: str, asset_id: str, limit: str) -> dict[str, Any]:
        zero = format_stub_display("0", asset_id)
        shown = format_stub_display(limit, asset_id)
        return {
            "budget_authority_id": authority,
            "asset_id": asset_id,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "limit_amount": limit,
            "limit_amount_display": shown,
            "spent_amount": "0",
            "spent_amount_display": zero,
            "held_amount": "0",
            "held_amount_display": zero,
            "unknown_amount": "0",
            "unknown_amount_display": zero,
            "remaining_amount": limit,
            "remaining_amount_display": shown,
        }

    def transport(self) -> StubTransport:
        """Return a synchronous ``httpx.BaseTransport`` bound to this stub node."""
        return StubTransport(self)

    def register_royalty_policy(self, policy: dict[str, Any]) -> None:
        """Register a ``RoyaltyPolicyResponse`` fixture on this stub node."""
        self.validator.validate_value(
            policy,
            {"$ref": "#/components/schemas/RoyaltyPolicyResponse"},
            "register_royalty_policy",
        )
        self._royalty_policies[policy["royalty_policy_digest"]] = copy.deepcopy(policy)

    def register_allocation(self, allocation: dict[str, Any]) -> None:
        """Register an ``AllocationResponse`` fixture on this stub node."""
        self.validator.validate_value(
            allocation,
            {"$ref": "#/components/schemas/AllocationResponse"},
            "register_allocation",
        )
        self._allocations[allocation["allocation_digest"]] = copy.deepcopy(allocation)

    def push_event(
        self,
        kind: str,
        *,
        operation_id: str | None = None,
        episode_id: str | None = None,
        term_cid: str | None = None,
        sealed_id: str | None = None,
        sender_authority_id: str | None = None,
        checkpoint_seq: str | None = None,
        deadline: str | None = None,
        dispute: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Inject one validated inbound event onto the stub node's event feed."""
        self._seq += 1
        default_sender = ACT1_SAM_ACCOUNT if self.persona.name == "provider" else ACT1_ALEX_ACCOUNT
        dispute_copy: dict[str, Any] | None = None
        if dispute is not None:
            dispute_copy = copy.deepcopy(dispute)
            asset_id = dispute_copy.get("asset_id", FIXTURE_ASSET_ID)
            if "disputed_amount" in dispute_copy and "disputed_amount_display" not in dispute_copy:
                dispute_copy["disputed_amount_display"] = format_stub_display(
                    dispute_copy["disputed_amount"],
                    asset_id,
                )
            principal = {
                ACT1_HOLD_PRIMARY_ID: ACT1_PRIMARY_PRINCIPAL,
                ACT1_HOLD_SECONDARY_ID: ACT1_SECONDARY_PRINCIPAL,
            }.get(dispute_copy.get("hold_id"))
            if principal is not None:
                dispute_copy.setdefault("payer_receives_limit", principal)
                dispute_copy.setdefault("payee_receives_limit", principal)
            for amount_key in (
                "payer_receives_limit",
                "payee_receives_limit",
                "proposed_payer_amount",
                "proposed_payee_amount",
            ):
                if dispute_copy.get(amount_key) is not None and f"{amount_key}_display" not in dispute_copy:
                    dispute_copy[f"{amount_key}_display"] = format_stub_display(
                        dispute_copy[amount_key],
                        asset_id,
                    )
        event: dict[str, Any] = {
            "seq": str(self._seq),
            "event_id": f"evt-{self._seq}",
            "kind": kind,
            "operation_id": operation_id,
            "episode_id": episode_id,
            "term_cid": term_cid,
            "sealed_id": sealed_id,
            "verification": {
                "verified": True,
                "sender_authority_id": sender_authority_id or default_sender,
                "policy_epoch": self._policy_epoch,
                "checkpoint_seq": checkpoint_seq,
            },
            "deadline": deadline,
            "dispute": dispute_copy,
            "payload": _with_event_display_twins(payload or {}),
        }
        self.validator.validate_value(event, {"$ref": "#/components/schemas/AgentEvent"}, "push_event")
        self._events.append(event)
        return copy.deepcopy(event)

    def inject_error(
        self,
        operation_id: str,
        *,
        status: int,
        code: str,
        detail: str,
        title: str | None = None,
        reason_codes: Sequence[str] = (),
        op_ref: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
        once: bool = True,
    ) -> None:
        """Script a problem+json error response for the next call to ``operation_id``."""
        self._injected_errors[operation_id] = InjectedProblem(
            status=status,
            code=code,
            detail=detail,
            title=title,
            reason_codes=tuple(reason_codes),
            operation_id=op_ref,
            retryable=retryable,
            evidence_ref=evidence_ref,
            once=once,
        )

    def queue_draft_decision(self, response_override: dict[str, Any]) -> None:
        """Queue a scripted ``DraftDecisionResponse`` for the next ``submit_draft`` call."""
        self._forced_draft_decisions.append(copy.deepcopy(response_override))

    def _next_digest(self) -> str:
        self._digest_counter += 1
        return fixture_digest(self._digest_counter)

    def _next_op_id(self, prefix: str = "op-act1") -> str:
        self._op_counter += 1
        if self._fresh:
            # Node operation ids are a 64-byte digest written as 128 hex characters.
            material = f"{self._node_id}:{prefix}:{self._op_counter}".encode()
            return hashlib.sha512(material).hexdigest()
        return f"{prefix}-{self._op_counter}"

    def _append_event(
        self,
        kind: str,
        *,
        operation_id: str | None = None,
        episode_id: str | None = None,
        term_cid: str | None = None,
        sealed_id: str | None = None,
        sender_authority_id: str | None = None,
        checkpoint_seq: str | None = None,
        deadline: str | None = None,
        dispute: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.push_event(
            kind,
            operation_id=operation_id,
            episode_id=episode_id,
            term_cid=term_cid,
            sealed_id=sealed_id,
            sender_authority_id=sender_authority_id,
            checkpoint_seq=checkpoint_seq,
            deadline=deadline,
            dispute=dispute,
            payload=payload,
        )

    def _problem(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        instance: str,
        title: str | None = None,
        reason_codes: Sequence[str] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        body = {
            "type": f"urn:wwaa-poc:problem:{code}",
            "title": title or code.replace("_", " ").title(),
            "status": status,
            "detail": detail,
            "instance": instance,
            "code": code,
            "reason_codes": list(reason_codes),
            "operation_id": operation_id,
            "retryable": retryable,
            "evidence_ref": evidence_ref,
        }
        return status, body, {"Content-Type": PROBLEM_MEDIA_TYPE}

    def handle_httpx_request(self, request: httpx.Request) -> httpx.Response:
        """Strictly parse, validate, dispatch, and response-validate one ``httpx.Request``."""
        raw_path = request.url.path
        method = request.method.upper()
        matched = self.validator.match(method, raw_path)
        if matched is None:
            status, body, headers = self._problem(
                status=404,
                code="NOT_FOUND",
                detail=f"no route for {method} {raw_path}",
                instance=raw_path,
            )
            self.request_log.append((method, raw_path, status))
            return httpx.Response(status, json=body, headers=headers)

        req_headers = dict(request.headers.items())
        token_ctx, auth_err = self._authenticate(req_headers, matched, raw_path)
        if auth_err is not None:
            status, body, headers = auth_err
            return self._finish(matched, status, body, headers, raw_path)

        assert token_ctx is not None

        raw_bytes = request.content
        has_body = len(raw_bytes) > 0
        parsed_body: Any = None
        if method == "POST":
            try:
                parsed_body = _parse_strict_json(raw_bytes)
                if not isinstance(parsed_body, dict):
                    raise _StrictJsonError("request body must be a JSON object")
            except _StrictJsonError as exc:
                status, body, headers = self._problem(
                    status=400,
                    code="SCHEMA_INVALID",
                    detail=f"UNTYPED_PROPOSAL: {exc}",
                    reason_codes=("UNTYPED_PROPOSAL",),
                    instance=raw_path,
                )
                return self._finish(matched, status, body, headers, raw_path)
        elif has_body:
            try:
                parsed_body = _parse_strict_json(raw_bytes)
            except _StrictJsonError as exc:
                status, body, headers = self._problem(
                    status=400,
                    code="SCHEMA_INVALID",
                    detail=f"UNTYPED_PROPOSAL: {exc}",
                    reason_codes=("UNTYPED_PROPOSAL",),
                    instance=raw_path,
                )
                return self._finish(matched, status, body, headers, raw_path)

        query_items = parse_qsl(request.url.query.decode("utf-8"), keep_blank_values=True)
        try:
            parsed_query = self.validator.validate_request(
                matched,
                headers=req_headers,
                query_items=query_items,
                json_body=parsed_body,
                has_body=has_body,
            )
        except SchemaValidationError as exc:
            status, body, headers = self._problem(
                status=400,
                code="SCHEMA_INVALID",
                detail=str(exc),
                instance=raw_path,
            )
            return self._finish(matched, status, body, headers, raw_path)

        injected = self._injected_errors.get(matched.operation_id)
        if injected is not None:
            if injected.once:
                self._injected_errors.pop(matched.operation_id, None)
            status, body, headers = self._problem(
                status=injected.status,
                code=injected.code,
                detail=injected.detail,
                title=injected.title,
                reason_codes=injected.reason_codes,
                operation_id=injected.operation_id,
                retryable=injected.retryable,
                evidence_ref=injected.evidence_ref,
                instance=raw_path,
            )
            return self._finish(matched, status, body, headers, raw_path)

        idem_key = request.headers.get("Idempotency-Key")
        body_fingerprint = json.dumps(parsed_body, sort_keys=True) if has_body else ""
        if method == "POST" and idem_key is not None:
            cache_key = (method, raw_path, idem_key)
            cached = self._idempotency.get(cache_key)
            if cached is not None:
                prev_fp, prev_status, prev_body, prev_headers = cached
                if prev_fp != body_fingerprint:
                    status, body, headers = self._problem(
                        status=409,
                        code="IDEMPOTENCY_KEY_REUSED",
                        detail=f"Idempotency-Key {idem_key!r} reused with a different request body",
                        instance=raw_path,
                    )
                    return self._finish(matched, status, body, headers, raw_path)
                return self._finish(
                    matched,
                    prev_status,
                    copy.deepcopy(prev_body),
                    dict(prev_headers),
                    raw_path,
                )

        status, body, headers = self._dispatch(
            matched,
            token_ctx,
            parsed_query=parsed_query,
            body=parsed_body,
            raw_path=raw_path,
        )

        if method == "POST" and idem_key is not None and 200 <= status < 300:
            self._idempotency[(method, raw_path, idem_key)] = (
                body_fingerprint,
                status,
                copy.deepcopy(body),
                dict(headers),
            )

        return self._finish(matched, status, body, headers, raw_path)

    def _finish(
        self,
        matched: MatchedOperation,
        status: int,
        body: dict[str, Any],
        headers: dict[str, str],
        raw_path: str,
    ) -> httpx.Response:
        media_type = headers.get("Content-Type", "application/json")
        self.validator.validate_response(
            matched,
            status_code=status,
            media_type=media_type,
            headers=headers,
            json_body=body,
        )
        self.request_log.append((matched.method, raw_path, status))
        return httpx.Response(status, json=body, headers=headers)

    def _authenticate(
        self,
        headers: dict[str, str],
        matched: MatchedOperation,
        raw_path: str,
    ) -> tuple[StubToken | None, tuple[int, dict[str, Any], dict[str, str]] | None]:
        auth_val = None
        for k, v in headers.items():
            if k.lower() == "authorization":
                auth_val = v
                break
        if not auth_val or not auth_val.lower().startswith("bearer "):
            return None, self._problem(
                status=401,
                code="TOKEN_INVALID",
                detail="missing or malformed Authorization bearer token",
                instance=raw_path,
            )
        token_str = auth_val.split(" ", 1)[1].strip()
        caller = self._tokens.get(token_str)
        if caller is None:
            return None, self._problem(
                status=401,
                code="TOKEN_INVALID",
                detail="bearer token is not recognised by this stub node",
                instance=raw_path,
            )
        if matched.capability not in caller.capabilities:
            return None, self._problem(
                status=403,
                code="CAPABILITY_MISSING",
                detail=f"token lacks required capability {matched.capability!r}",
                instance=raw_path,
            )
        return caller, None

    def _earnings_body(self) -> dict[str, Any]:
        """Sum finalized allocations whose royalty policy this node has registered."""
        totals: dict[tuple[str, str | None], int] = {}
        order: list[tuple[str, str | None]] = []
        include_demurrage = False
        for allocation in self._allocations.values():
            if allocation.get("finalized") is not True:
                continue
            if allocation.get("royalty_policy_digest") not in self._royalty_policies:
                continue
            if allocation.get("allocation_digest") == ACT2_ALLOCATION_DIGEST:
                include_demurrage = True
            for leg in allocation.get("legs", []):
                key = (leg["payee_account_id"], leg.get("role_label"))
                if key not in totals:
                    order.append(key)
                    totals[key] = 0
                totals[key] += int(leg["amount"])
        payees: list[dict[str, Any]] = []
        for payee_account_id, role_label in order:
            amount = str(totals[(payee_account_id, role_label)])
            row: dict[str, Any] = {
                "payee_account_id": payee_account_id,
                "amount": amount,
                "amount_display": format_stub_display(amount),
            }
            if role_label is not None:
                row["role_label"] = role_label
            payees.append(row)
        body: dict[str, Any] = {
            "account_id": self._account_id,
            "watermark": self._watermark,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "payees": payees,
        }
        if include_demurrage:
            body["commons_demurrage"] = ACT2_COMMONS_DEMURRAGE
            body["commons_demurrage_display"] = format_stub_display(ACT2_COMMONS_DEMURRAGE)
        return body

    def _dispatch(
        self,
        matched: MatchedOperation,
        caller: StubToken,
        *,
        parsed_query: dict[str, Any],
        body: Any,
        raw_path: str,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        op = matched.operation_id
        params = matched.path_params
        json_hdr = {"Content-Type": "application/json"}

        if op == "get_health":
            return 200, {
                "status": "ok",
                "node_id": self._node_id,
                "account_id": self._account_id,
                "policy_epoch": self._policy_epoch,
                "watermark": self._watermark,
            }, json_hdr

        if op == "get_meta":
            action_kinds = self.validator.schemas["ActionKind"]["enum"]
            return 200, {
                "api_version": "v1",
                "openapi_digest": ACT1_OPENAPI_DIGEST,
                "action_kinds": list(action_kinds),
                "capabilities": list(caller.capabilities),
            }, json_hdr

        if op == "get_principal":
            budgets = [] if self._budget is None else [copy.deepcopy(self._budget)]
            return 200, {
                "account_id": self._account_id,
                "node_id": self._node_id,
                "policy_epoch": self._policy_epoch,
                "watermark": self._watermark,
                "mandates": copy.deepcopy(self._mandates),
                "budgets": budgets,
            }, json_hdr

        if op == "list_peers":
            peers = [
                {"account_id": account_id, "node_id": node_id}
                for account_id, node_id in account_directory(self._fresh)
                if account_id != self._account_id
            ]
            return 200, {"account_id": self._account_id, "peers": peers}, json_hdr

        if op == "get_balances":
            return 200, {
                "account_id": self._account_id,
                "watermark": self._watermark,
                "balances": copy.deepcopy(self._balances),
            }, json_hdr

        if op == "get_earnings":
            return 200, self._earnings_body(), json_hdr

        if op == "list_holds":
            return 200, {
                "account_id": self._account_id,
                "watermark": self._watermark,
                "holds": copy.deepcopy(self._holds),
            }, json_hdr

        if op == "request_mandate":
            digest = self._next_digest()
            handoff = {
                "approval_request_digest": digest,
                "kind": "MANDATE_ISSUE",
                "url": f"{ACT1_OWNER_CONSOLE_BASE}/approve/{digest}",
                "account_id": self._account_id,
                "node_id": self._node_id,
                "expires_at": body["expires_at"],
                "status": "PENDING",
            }
            self._approvals[digest] = handoff
            self._pending_mandates[digest] = copy.deepcopy(body)
            return 202, {
                "decision": "INDETERMINATE",
                "sub_state": "NEEDS_APPROVAL",
                "reason_codes": ["APPROVAL_REQUIRED"],
                "approval": copy.deepcopy(handoff),
            }, json_hdr

        if op == "register_app_schema":
            cid = ACT1_APP_SCHEMA_CID if len(self._app_schemas) <= 1 else self._next_digest()
            self._app_schemas[cid] = copy.deepcopy(body["schema_document"])
            return 201, {"app_schema_cid": cid}, json_hdr

        if op == "submit_terms_draft":
            app_schema_cid = body["app_terms"]["app_schema_cid"]
            if app_schema_cid not in self._app_schemas:
                return self._problem(
                    status=422,
                    code="UNSUPPORTED_APP_SCHEMA",
                    detail=f"app_schema_cid {app_schema_cid} is not registered",
                    instance=raw_path,
                )
            pterms = copy.deepcopy(body["protocol_terms"])
            bond = pterms.get("bond_ref")
            if bond is None:
                pterms["bond_ref"] = ACT1_BOND_REF
            elif bond != ACT1_BOND_REF:
                return self._problem(
                    status=422,
                    code="SCHEMA_INVALID",
                    detail="bond_ref must equal this account's genesis bond",
                    instance=raw_path,
                )
            asset_id = pterms["asset_id"]
            is_act1_default = (
                pterms["price"] == ACT1_PRIMARY_PRINCIPAL and len(pterms.get("holds", [])) == 2
            )
            term_cid = ACT1_TERM_CID if is_act1_default else self._next_digest()
            previews = (
                [
                    {
                        "hold_id": pterms["holds"][0]["hold_id"],
                        "principal_amount": ACT1_PRIMARY_PRINCIPAL,
                        "principal_amount_display": format_stub_display(ACT1_PRIMARY_PRINCIPAL, asset_id),
                        "carry_amount": ACT1_PRIMARY_CARRY,
                        "carry_amount_display": format_stub_display(ACT1_PRIMARY_CARRY, asset_id),
                        "locked_amount": ACT1_PRIMARY_LOCKED,
                        "locked_amount_display": format_stub_display(ACT1_PRIMARY_LOCKED, asset_id),
                        "max_hold_epochs": pterms["holds"][0]["max_hold_epochs"],
                    },
                    {
                        "hold_id": pterms["holds"][1]["hold_id"],
                        "principal_amount": ACT1_SECONDARY_PRINCIPAL,
                        "principal_amount_display": format_stub_display(ACT1_SECONDARY_PRINCIPAL, asset_id),
                        "carry_amount": ACT1_SECONDARY_CARRY,
                        "carry_amount_display": format_stub_display(ACT1_SECONDARY_CARRY, asset_id),
                        "locked_amount": ACT1_SECONDARY_LOCKED,
                        "locked_amount_display": format_stub_display(ACT1_SECONDARY_LOCKED, asset_id),
                        "max_hold_epochs": pterms["holds"][1]["max_hold_epochs"],
                    },
                ]
                if is_act1_default
                else [
                    {
                        "hold_id": h["hold_id"],
                        "principal_amount": h["amount"],
                        "principal_amount_display": format_stub_display(h["amount"], asset_id),
                        "carry_amount": "0",
                        "carry_amount_display": format_stub_display("0", asset_id),
                        "locked_amount": h["amount"],
                        "locked_amount_display": format_stub_display(h["amount"], asset_id),
                        "max_hold_epochs": h["max_hold_epochs"],
                    }
                    for h in pterms.get("holds", [])
                ]
            )
            all_in = ACT1_TOTAL_LOCKED if is_act1_default else pterms["price"]
            # Preserve application-supplied observation_slots and namespaced labels verbatim.
            pinned = {
                "term_cid": term_cid,
                "hash_suite": "shake256-512",
                "protocol_terms": pinned_protocol_terms_view(pterms),
                "app_terms": copy.deepcopy(body["app_terms"]),
                "all_in_total": {
                    "asset_id": asset_id,
                    "exponent": pterms["exponent"],
                    "amount": all_in,
                    "amount_display": format_stub_display(all_in, asset_id),
                },
                "hold_previews": previews,
                "signed": True,
            }
            if is_act1_default:
                pinned.update(act1_pinned_aggregates(asset_id))
            else:
                carry_total = 0
                for preview in previews:
                    carry_total += int(preview["carry_amount"])
                carry_text = str(carry_total)
                pinned["carry_buffer_total"] = carry_text
                pinned["carry_buffer_total_display"] = format_stub_display(carry_text, asset_id)
            self._terms[term_cid] = pinned
            self._term_sources[term_cid] = copy.deepcopy(pterms)
            self._note_parties(term_cid, payee=self._account_id)
            return 201, copy.deepcopy(pinned), json_hdr

        if op == "get_terms":
            found = self._terms.get(params["term_cid"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown term_cid {params['term_cid']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "submit_draft":
            return self._handle_submit_draft(body, json_hdr)

        if op == "list_operations":
            stage = parsed_query.get("stage")
            limit = parsed_query.get("limit", 50)
            ops = [
                copy.deepcopy(item)
                for item in self._operations.values()
                if stage is None or item["stage"] == stage
            ]
            return 200, {"operations": ops[:limit]}, json_hdr

        if op == "get_operation":
            found = self._operations.get(params["operation_id"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown operation {params['operation_id']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "reconcile_operation":
            return self._handle_reconcile(params["operation_id"], raw_path, json_hdr)

        if op == "redeliver_operation":
            return self._handle_redeliver(params["operation_id"], body, raw_path, json_hdr)

        if op == "get_approval":
            found = self._approvals.get(params["approval_request_digest"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown approval_request_digest {params['approval_request_digest']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "get_events":
            cursor_str = parsed_query.get("cursor")
            limit = parsed_query.get("limit", 50)
            kinds = parsed_query.get("kinds")
            start_seq = int(cursor_str) if cursor_str and cursor_str.isdigit() else 0
            matching = [
                ev
                for ev in self._events
                if int(ev["seq"]) > start_seq and (kinds is None or ev["kind"] in kinds)
            ]
            page = matching[:limit]
            has_more = len(matching) > limit
            next_cursor = page[-1]["seq"] if page else str(start_seq)
            return 200, {
                "events": copy.deepcopy(page),
                "next_cursor": next_cursor,
                "has_more": has_more,
            }, json_hdr

        if op == "ingest_episode":
            if body["app_schema_cid"] not in self._app_schemas:
                return self._problem(
                    status=422,
                    code="UNSUPPORTED_APP_SCHEMA",
                    detail=f"app_schema_cid {body['app_schema_cid']} is not registered",
                    instance=raw_path,
                )
            rev_digest = self._next_digest()
            revision = {
                "revision_digest": rev_digest,
                "object_id": body["object_id"],
                "spine_class": "EPISODES",
                "compartment": "PRIVATE",
                "purpose": body["purpose"],
                "author_principal": self._account_id,
                "status": "CAPTURED",
                "source_label": "app:ingested_unverified",
                "license_digest": None,
                "supersedes": None,
                "valid_from": body.get("valid_from") or "0",
                "valid_to": body.get("valid_to"),
                "observed_at": self._watermark,
                "recorded_at": self._watermark,
                "payload_digest": self._next_digest(),
                "payload": copy.deepcopy(body["payload"]),
            }
            self._revisions[rev_digest] = revision
            self._append_event(
                "episode.captured",
                episode_id=rev_digest,
                payload={"object_id": body["object_id"], "status": "CAPTURED"},
            )
            return 201, {
                "revision_digest": rev_digest,
                "object_id": body["object_id"],
                "spine_class": "EPISODES",
                "status": "CAPTURED",
                "source_label": "app:ingested_unverified",
            }, json_hdr

        if op == "request_promotion":
            src = body["source_revision_digest"]
            if src not in self._revisions:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown source_revision_digest {src}",
                    instance=raw_path,
                )
            proposal_id = self._next_op_id("promo")
            needs_owner = body["target_spine_class"] == "PROCEDURES"
            approval = None
            if needs_owner:
                appr_digest = self._next_digest()
                approval = {
                    "approval_request_digest": appr_digest,
                    "kind": "PROMOTION_APPROVAL",
                    "url": f"{ACT1_OWNER_CONSOLE_BASE}/approve/{appr_digest}",
                    "account_id": self._account_id,
                    "node_id": self._node_id,
                    "expires_at": "168",
                    "status": "PENDING",
                }
                self._approvals[appr_digest] = approval
            record = {
                "proposal_id": proposal_id,
                "source_revision_digest": src,
                "target_object_id": body["target_object_id"],
                "target_spine_class": body["target_spine_class"],
                "status": "NEEDS_APPROVAL" if needs_owner else "PENDING",
                "approval": approval,
                "reason_codes": ["APPROVAL_REQUIRED"] if needs_owner else [],
            }
            self._promotion_proposals[proposal_id] = record
            return 202, copy.deepcopy(record), json_hdr

        if op == "get_promotion_proposal":
            found = self._promotion_proposals.get(params["proposal_id"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown promotion proposal {params['proposal_id']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "query_spine":
            spine_class = parsed_query.get("spine_class")
            object_id = parsed_query.get("object_id")
            status_filter = parsed_query.get("status")
            limit = parsed_query.get("limit", 50)
            results = []
            for rev in self._revisions.values():
                if spine_class is not None and rev["spine_class"] != spine_class:
                    continue
                if object_id is not None and rev["object_id"] != object_id:
                    continue
                if status_filter is not None and rev["status"] != status_filter:
                    continue
                results.append(copy.deepcopy(rev))
            return 200, {"revisions": results[:limit], "watermark": self._watermark}, json_hdr

        if op == "get_spine_revision":
            found = self._revisions.get(params["revision_digest"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown spine revision {params['revision_digest']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "submit_bom_draft":
            bom_digest = self._next_digest()
            bom = {
                "bom_revision_digest": bom_digest,
                "tenant": self._account_id,
                "bom_id": body["bom_id"],
                "bom_revision": body["bom_revision"],
                "supersedes_manifest_digest": body.get("supersedes_manifest_digest"),
                "artifact": copy.deepcopy(body["artifact"]),
                "observer_policy_digest": body["observer_policy_digest"],
                "evidence_graph_root": self._next_digest(),
                "evidence_as_of_position": str(len(self._revisions)),
                "evidence_at": self._watermark,
                "limits": copy.deepcopy(body["limits"]),
                "dependencies": copy.deepcopy(body.get("dependencies", [])),
                "unknown_dependencies": copy.deepcopy(body.get("unknown_dependencies", [])),
                "revoked_dependencies": copy.deepcopy(body.get("revoked_dependencies", [])),
                "completeness_label": body["completeness_label"],
                "royalty_policy_digest": None,
                "use_receipt_digests": [],
            }
            self._boms[bom_digest] = bom
            return 201, copy.deepcopy(bom), json_hdr

        if op == "get_bom":
            found = self._boms.get(params["bom_revision_digest"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown bom_revision_digest {params['bom_revision_digest']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "create_sealed":
            if self._fresh:
                return self._fresh_create_sealed(body, json_hdr)
            op_id = self._next_op_id("op-sealed")
            sealed_id = f"sealed-{self._op_counter}"
            ep_digest = self._next_digest()
            self._sealed[sealed_id] = {
                "sealed_id": sealed_id,
                "term_cid": body["term_cid"],
                "sender_authority_id": self._account_id,
                "episode_digest": ep_digest,
                "plaintext": copy.deepcopy(body["plaintext"]),
            }
            self._append_event(
                "sealed.received",
                operation_id=op_id,
                term_cid=body["term_cid"],
                sealed_id=sealed_id,
                sender_authority_id=self._account_id,
                payload={"sealed_id": sealed_id},
            )
            return 202, {
                "sealed_id": sealed_id,
                "operation_id": op_id,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "DISPATCHED",
                "signer_invoked": True,
            }, json_hdr

        if op == "open_sealed":
            if self._fresh:
                return self._fresh_open_sealed(params, raw_path)
            found = self._sealed.get(params["sealed_id"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown sealed_id {params['sealed_id']}",
                    instance=raw_path,
                )
            ep_digest = found["episode_digest"]
            self._revisions.setdefault(
                ep_digest,
                {
                    "revision_digest": ep_digest,
                    "object_id": f"sealed-open-{found['sealed_id']}",
                    "spine_class": "EPISODES",
                    "compartment": "PRIVATE",
                    "purpose": body["purpose"],
                    "author_principal": self._account_id,
                    "status": "CAPTURED",
                    "source_label": "node:sealed_opened",
                    "license_digest": None,
                    "supersedes": None,
                    "valid_from": "0",
                    "valid_to": None,
                    "observed_at": self._watermark,
                    "recorded_at": self._watermark,
                    "payload_digest": self._next_digest(),
                    "payload": {"sealed_id": found["sealed_id"]},
                },
            )
            self._append_event(
                "episode.captured",
                episode_id=ep_digest,
                term_cid=found["term_cid"],
                sealed_id=found["sealed_id"],
                payload={"sealed_opened": found["sealed_id"]},
            )
            headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
            return 200, copy.deepcopy(found), headers

        if op == "request_bundle_export":
            bundle_id = self._next_op_id("bundle-exp")
            appr_digest = self._next_digest()
            approval = {
                "approval_request_digest": appr_digest,
                "kind": "CLIENT_REBIND",
                "url": f"{ACT1_OWNER_CONSOLE_BASE}/approve/{appr_digest}",
                "account_id": self._account_id,
                "node_id": self._node_id,
                "expires_at": "168",
                "status": "PENDING",
            }
            self._approvals[appr_digest] = approval
            rec = {
                "bundle_id": bundle_id,
                "direction": "EXPORT",
                "status": "NEEDS_APPROVAL",
                "approval": approval,
                "bundle_b64": None,
                "import_report": None,
                "reason_codes": ["APPROVAL_REQUIRED"],
            }
            self._bundles[bundle_id] = rec
            return 202, copy.deepcopy(rec), json_hdr

        if op == "request_bundle_import":
            bundle_id = self._next_op_id("bundle-imp")
            rec = {
                "bundle_id": bundle_id,
                "direction": "IMPORT",
                "status": "IMPORTED",
                "approval": None,
                "bundle_b64": None,
                "import_report": {
                    "verify2_equal": True,
                    "manifest_digest": body.get("expected_manifest_digest") or self._next_digest(),
                    "items_verified": "3",
                    "writer_fence": self._next_digest(),
                },
                "reason_codes": [],
            }
            self._bundles[bundle_id] = rec
            self._bundle_import_ids.append(bundle_id)
            return 202, copy.deepcopy(rec), json_hdr

        if op == "list_bundle_imports":
            limit = parsed_query.get("limit", 50)
            newest_first = [
                copy.deepcopy(self._bundles[bid])
                for bid in reversed(self._bundle_import_ids)
                if bid in self._bundles
            ]
            return 200, {"imports": newest_first[:limit]}, json_hdr

        if op == "get_bundle":
            found = self._bundles.get(params["bundle_id"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown bundle_id {params['bundle_id']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "get_royalty_policy":
            found = self._royalty_policies.get(params["royalty_policy_digest"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown royalty_policy_digest {params['royalty_policy_digest']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        if op == "get_allocation":
            found = self._allocations.get(params["allocation_digest"])
            if found is None:
                return self._problem(
                    status=404,
                    code="NOT_FOUND",
                    detail=f"unknown allocation_digest {params['allocation_digest']}",
                    instance=raw_path,
                )
            return 200, copy.deepcopy(found), json_hdr

        return self._problem(
            status=501,
            code="NOT_IMPLEMENTED",
            detail=f"stub does not implement {op}",
            instance=raw_path,
        )

    def _open_act1_holds_list(self, term_cid: str) -> list[dict[str, Any]]:
        return [
            {
                "hold_id": ACT1_HOLD_PRIMARY_ID,
                "term_cid": term_cid,
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "principal_amount": ACT1_PRIMARY_PRINCIPAL,
                "principal_amount_display": format_stub_display(ACT1_PRIMARY_PRINCIPAL),
                "carry_amount": ACT1_PRIMARY_CARRY,
                "carry_amount_display": format_stub_display(ACT1_PRIMARY_CARRY),
                "locked_amount": ACT1_PRIMARY_LOCKED,
                "locked_amount_display": format_stub_display(ACT1_PRIMARY_LOCKED),
                "live_amount": ACT1_PRIMARY_LOCKED,
                "live_amount_display": format_stub_display(ACT1_PRIMARY_LOCKED),
                "state": "OPEN",
                "max_hold_epochs": "168",
                "frozen_slices": [],
                "open_claims": [],
            },
            {
                "hold_id": ACT1_HOLD_SECONDARY_ID,
                "term_cid": term_cid,
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "principal_amount": ACT1_SECONDARY_PRINCIPAL,
                "principal_amount_display": format_stub_display(ACT1_SECONDARY_PRINCIPAL),
                "carry_amount": ACT1_SECONDARY_CARRY,
                "carry_amount_display": format_stub_display(ACT1_SECONDARY_CARRY),
                "locked_amount": ACT1_SECONDARY_LOCKED,
                "locked_amount_display": format_stub_display(ACT1_SECONDARY_LOCKED),
                "live_amount": ACT1_SECONDARY_LOCKED,
                "live_amount_display": format_stub_display(ACT1_SECONDARY_LOCKED),
                "state": "OPEN",
                "max_hold_epochs": "168",
                "frozen_slices": [],
                "open_claims": [],
            },
        ]

    def _confirmed_record(
        self,
        *,
        op_id: str,
        proposal_id: str,
        action: str,
        intent_digest: str,
        term_cid: str | None,
    ) -> dict[str, Any]:
        return {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": proposal_id,
            "action_kind": action,
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "CONFIRMED",
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": None,
            "next_poll_ms": None,
        }

    def _store_confirmed(
        self,
        *,
        op_id: str,
        proposal_id: str,
        action: str,
        intent_digest: str,
        term_cid: str | None,
    ) -> dict[str, Any]:
        record = self._confirmed_record(
            op_id=op_id,
            proposal_id=proposal_id,
            action=action,
            intent_digest=intent_digest,
            term_cid=term_cid,
        )
        self._operations[op_id] = record
        self._append_event(
            "operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            payload={"stage": "CONFIRMED", "action_kind": action},
        )
        return record

    def _fresh_drop_ack(
        self,
        *,
        op_id: str,
        proposal_id: str,
        action: str,
        intent_digest: str,
        term_cid: str | None,
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]] | None:
        if not self._lost_ack_armed:
            return None
        self._lost_ack_armed = False
        record = self._confirmed_record(
            op_id=op_id,
            proposal_id=proposal_id,
            action=action,
            intent_digest=intent_digest,
            term_cid=term_cid,
        )
        record["decision"] = "INDETERMINATE"
        record["sub_state"] = "PENDING"
        record["reason_codes"] = ["EFFECT_UNKNOWN"]
        record["stage"] = "UNKNOWN"
        record["next_poll_ms"] = 250
        self._operations[op_id] = record
        self._append_event(
            "operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            payload={"stage": "UNKNOWN", "reason": "EFFECT_UNKNOWN"},
        )
        return 202, self._draft_decision_from_op(record), json_hdr

    def _deny_draft(
        self,
        *,
        op_id: str,
        proposal_id: str,
        action: str,
        intent_digest: str,
        term_cid: str | None,
        reason: str,
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        record = self._confirmed_record(
            op_id=op_id,
            proposal_id=proposal_id,
            action=action,
            intent_digest=intent_digest,
            term_cid=term_cid,
        )
        record["decision"] = "DENY"
        record["reason_codes"] = [reason]
        record["stage"] = "DENIED"
        record["signer_invoked"] = False
        self._operations[op_id] = record
        return 200, self._draft_decision_from_op(record), json_hdr

    def _advert_terms(self, term_cid: str) -> dict[str, Any]:
        source = self._term_sources[term_cid]
        row = self._terms[term_cid]
        holds: list[dict[str, Any]] = []
        for hold in source.get("holds", []):
            item = {
                "hold_id": hold["hold_id"],
                "amount": hold["amount"],
                "release_rule_digest": hold["release_rule_digest"],
                "max_hold_epochs": hold["max_hold_epochs"],
            }
            for key in ("default_action", "claim_window_epochs", "settle_slot"):
                if hold.get(key) is not None:
                    item[key] = hold[key]
            holds.append(item)
        return {
            "schema": "wwaa-poc/terms/1",
            "hash_suite": "shake256-512",
            "asset_id": source["asset_id"],
            "exponent": source["exponent"],
            "price": source["price"],
            "fees": list(source.get("fees", [])),
            "holds": holds,
            "completion_predicate_digest": source["completion_predicate_digest"],
            "dispute_policy_digest": source["dispute_policy_digest"],
            "rights_dependencies": list(source.get("rights_dependencies", [])),
            "observation_slots": list(source.get("observation_slots", [])),
            "bond_ref": source.get("bond_ref"),
            "app_terms": {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": row["app_terms"]["app_schema_cid"],
                "body": copy.deepcopy(row["app_terms"]["body"]),
            },
        }

    def _capture_episode(self, *, object_id: str, purpose: str, author: str, payload: dict[str, Any]) -> str:
        digest = self._next_digest()
        self._revisions[digest] = {
            "revision_digest": digest,
            "object_id": object_id,
            "spine_class": "EPISODES",
            "compartment": "MESH",
            "purpose": purpose,
            "author_principal": author,
            "status": "CAPTURED",
            "source_label": "mesh:external_unverified",
            "license_digest": None,
            "supersedes": None,
            "valid_from": "0",
            "valid_to": None,
            "observed_at": self._watermark,
            "recorded_at": self._watermark,
            "payload_digest": self._next_digest(),
            "payload": payload,
        }
        return digest

    def receive_advert(
        self,
        *,
        sender_account_id: str,
        purpose: str,
        term_cid: str,
        pinned_row: dict[str, Any],
        terms_record: dict[str, Any],
        operation_id: str,
    ) -> None:
        """Record the payer-side capture of a provider route.advert."""
        preview = copy.deepcopy(pinned_row)
        preview["signed"] = False
        self._terms[term_cid] = preview
        self._note_parties(term_cid, payee=sender_account_id, payer=self._account_id)
        payload = {
            "schema": "wwaa-poc/route.advert/1",
            "revision": "1",
            "topic": f"offer-{sender_account_id}",
            "coarse_scope": purpose,
            "availability_hint": "open",
            "app_synopsis": {"term_cid": term_cid, "terms": terms_record},
        }
        episode_id = self._capture_episode(
            object_id=f"advert-offer-{sender_account_id}",
            purpose=purpose,
            author=sender_account_id,
            payload=payload,
        )
        self._append_event(
            "episode.captured",
            operation_id=operation_id,
            episode_id=episode_id,
            term_cid=term_cid,
            sender_authority_id=sender_account_id,
            payload={"envelope_type": "route.advert", "purpose": purpose, "term_cid": term_cid},
        )

    def receive_quote(
        self,
        *,
        sender_account_id: str,
        purpose: str,
        term_cid: str,
        quote_payload: dict[str, Any],
        quote_digest: str,
        operation_id: str,
    ) -> None:
        """Record the payer-side capture of a commerce.quote."""
        episode_id = self._capture_episode(
            object_id=f"quote-{quote_digest[5:21]}",
            purpose=purpose,
            author=sender_account_id,
            payload=quote_payload,
        )
        self._append_event(
            "episode.captured",
            operation_id=operation_id,
            episode_id=episode_id,
            term_cid=term_cid,
            sender_authority_id=sender_account_id,
            payload={
                "envelope_type": "commerce.quote",
                "purpose": purpose,
                "term_cid": term_cid,
                "quote_digest": quote_digest,
            },
        )

    def _quote_payload(self, *, term_cid: str, purpose: str, expires_at: str) -> dict[str, Any]:
        source = self._term_sources.get(term_cid, {})
        holds = source.get("holds") or []
        lines: list[dict[str, str]] = []
        if holds:
            total = 0
            for index, hold in enumerate(holds):
                lines.append({"line_id": f"line-{index}", "label": purpose, "amount": hold["amount"]})
                total += int(hold["amount"])
            total_text = str(total)
        else:
            price = str(source.get("price", "0"))
            lines.append({"line_id": "line-0", "label": purpose, "amount": price})
            total_text = price
        return {
            "schema": "wwaa-poc/commerce.quote/1",
            "asset_id": source.get("asset_id", FIXTURE_ASSET_ID),
            "exponent": source.get("exponent", FIXTURE_ASSET_EXPONENT),
            "lines": lines,
            "total": total_text,
            "amount_breakdown_digest": term_cid,
            "term_cid": term_cid,
            "reservation_ref": None,
            "expires_at": expires_at,
        }

    @staticmethod
    def _canonical_json(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    def _app_terms_mismatch(self, body: dict[str, Any], term_cid: str | None) -> bool:
        """True when a term-bound draft carries app_terms other than the pinned object.

        Null app_terms is allowed, matching the gate. Canonical JSON stands in for
        ``record_digest``, which this recording cannot import.
        """
        if not term_cid:
            return False
        draft_terms = (body.get("proposed_params") or {}).get("app_terms")
        if draft_terms is None:
            return False
        pinned = (self._terms.get(term_cid) or {}).get("app_terms")
        if not isinstance(pinned, dict):
            return False
        return self._canonical_json(draft_terms) != self._canonical_json(pinned)

    def _note_parties(self, term_cid: str, *, payer: str | None = None, payee: str | None = None) -> None:
        # Payee and payer stay off the pinned-terms response (extra=forbid).
        row = self._term_parties.setdefault(term_cid, {"payer": None, "payee": None})
        if payer is not None:
            row["payer"] = payer
        if payee is not None:
            row["payee"] = payee

    def _protocol_holds(self, term_cid: str) -> list[dict[str, Any]]:
        source = self._term_sources.get(term_cid)
        if source and source.get("holds"):
            return list(source["holds"])
        row = self._terms.get(term_cid) or {}
        return list((row.get("protocol_terms") or {}).get("holds") or [])

    def _observation_slot(self, term_cid: str) -> str | None:
        source = self._term_sources.get(term_cid) or {}
        slots = list(source.get("observation_slots") or [])
        if not slots:
            row = self._terms.get(term_cid) or {}
            slots = list((row.get("protocol_terms") or {}).get("observation_slots") or [])
        if not slots:
            return None
        return str(slots[0])

    def _bound_hold_id(self, term_cid: str, slot: str) -> str:
        lines = self._protocol_holds(term_cid)
        for line in lines:
            if line.get("settle_slot") == slot:
                return str(line["hold_id"])
        if lines:
            return str(lines[0]["hold_id"])
        return ACT1_HOLD_PRIMARY_ID

    def _refundable_hold_id(self, term_cid: str) -> str:
        for line in self._protocol_holds(term_cid):
            if line.get("default_action") == "release" and not line.get("settle_slot"):
                return str(line["hold_id"])
        return ACT1_HOLD_SECONDARY_ID

    def _ensure_term_holds(self, term_cid: str) -> None:
        if any(hold.get("term_cid") == term_cid for hold in self._holds):
            return
        self._holds = self._open_act1_holds_list(term_cid)

    def _mark_hold(self, hold_id: str, state: str, open_claims: dict[str, str] | None = None) -> None:
        """Set the state of one hold row. ``open_claims`` maps each unpaid account to its amount."""
        for hold in self._holds:
            if hold["hold_id"] != hold_id:
                continue
            hold["state"] = state
            hold["open_claims"] = [
                {
                    "account_ref": account_ref,
                    "amount": amount,
                    "amount_display": format_stub_display(amount),
                    "secured_amount": "0",
                    "secured_amount_display": format_stub_display("0"),
                }
                for account_ref, amount in (open_claims or {}).items()
            ]
            if state in _CLOSED_HOLD_STATES:
                hold["live_amount"] = "0"
                hold["live_amount_display"] = format_stub_display("0")
            return

    def _is_breached(self, hold_id: str) -> bool:
        return any(hold["hold_id"] == hold_id and hold["state"] == "COVERAGE_BREACH" for hold in self._holds)

    def _term_has_ledger_hold(self, term_cid: str) -> bool:
        # sealed.py treats OPEN as finalized: a ledger row exists, not a terminal state.
        final = {"OPEN", "FROZEN", *_CLOSED_HOLD_STATES}
        return any(hold.get("term_cid") == term_cid and hold.get("state") in final for hold in self._holds)

    def _fresh_observe_reason(self, body: dict[str, Any], term_cid: str | None) -> str | None:
        if not term_cid:
            return None
        slot = self._observation_slot(term_cid)
        if slot is None:
            return None
        existing = self._observations.get((term_cid, slot))
        if existing is None:
            return None
        if existing["role"] != body["purpose"]:
            return "DATA_SCOPE_EXCEEDED"
        return None

    def _fresh_release_reason(self, body: dict[str, Any], term_cid: str | None) -> str | None:
        # The ledger's code when the signer is not the payee is PRINCIPAL_MISMATCH.
        # Ruling 23 admits only the payee, and only when the draft is addressed to the payer.
        parties = self._term_parties.get(term_cid or "") or {}
        if parties.get("payee") != self._account_id:
            return "PRINCIPAL_MISMATCH"
        if body["recipient_authority_id"] != parties.get("payer"):
            return "RECIPIENT_NOT_ALLOWED"
        return None

    def _push_notice_acceptance(self, body: dict[str, Any], term_cid: str, op_id: str) -> None:
        peer = self._linked.get(body["recipient_authority_id"])
        if peer is None:
            return
        pinned = self._terms.get(term_cid) or {}
        all_in = (pinned.get("all_in_total") or {}).get("amount") or ACT1_TOTAL_LOCKED
        peer._note_parties(term_cid, payer=self._account_id, payee=peer._account_id)
        peer._append_event(
            "notice.acceptance",
            operation_id=op_id,
            term_cid=term_cid,
            sender_authority_id=self._account_id,
            payload={
                "quote_digest": self._next_digest(),
                "max_total": str(all_in),
                "term_cid": term_cid,
            },
        )

    def _push_first_observation(
        self,
        body: dict[str, Any],
        term_cid: str,
        op_id: str,
        slot: str,
        digest: str,
    ) -> None:
        record = {
            "role": body["purpose"],
            "statement_digest": digest,
            "signers": {self._account_id},
            "slot": slot,
            "term_cid": term_cid,
        }
        self._observations[(term_cid, slot)] = record
        peer = self._linked.get(body["recipient_authority_id"])
        if peer is None:
            return
        peer._observations[(term_cid, slot)] = {
            "role": body["purpose"],
            "statement_digest": digest,
            "signers": {self._account_id},
            "slot": slot,
            "term_cid": term_cid,
        }
        peer._append_event(
            "request.observation",
            operation_id=op_id,
            term_cid=term_cid,
            sender_authority_id=self._account_id,
            payload={"term_cid": term_cid, "slot": slot, "statement_digest": digest},
        )

    def _already_emitted_hold(self, hold_id: str, state: str) -> bool:
        return any(
            event["kind"] == "hold.updated"
            and event["payload"].get("hold_id") == hold_id
            and event["payload"].get("state") == state
            for event in self._events
        )

    def _emit_hold_settled(self, term_cid: str, hold_id: str) -> None:
        if self._already_emitted_hold(hold_id, "SETTLED") or self._is_breached(hold_id):
            return
        self._ensure_term_holds(term_cid)
        self._mark_hold(hold_id, "SETTLED")
        payload: dict[str, Any] = {
            "hold_id": hold_id,
            "state": "SETTLED",
            "term_cid": term_cid,
            "payee_amount": ACT1_PRIMARY_PRINCIPAL,
            "demurrage": ACT1_PRIMARY_DEMURRAGE,
            "rebate": ACT1_PRIMARY_REBATE,
            **_act1_hold_amounts(hold_id),
        }
        if hold_id == ACT1_HOLD_PRIMARY_ID:
            payload["bond_lien_released"] = ACT1_PRIMARY_BOND_LIEN_RELEASED
        self._append_event(
            "hold.updated",
            operation_id=self._pay_operation_ids.get(term_cid),
            term_cid=term_cid,
            sender_authority_id=_LEDGER_ISSUER,
            payload=payload,
        )

    def _emit_hold_released(self, term_cid: str, hold_id: str) -> None:
        if self._already_emitted_hold(hold_id, "RELEASED") or self._is_breached(hold_id):
            return
        self._ensure_term_holds(term_cid)
        self._mark_hold(hold_id, "RELEASED")
        secondary = hold_id == ACT1_HOLD_SECONDARY_ID
        self._append_event(
            "hold.updated",
            operation_id=self._pay_operation_ids.get(term_cid),
            term_cid=term_cid,
            sender_authority_id=_LEDGER_ISSUER,
            payload={
                "hold_id": hold_id,
                "state": "RELEASED",
                "term_cid": term_cid,
                "demurrage": ACT1_SECONDARY_DEMURRAGE if secondary else "0",
                "returned": ACT1_SECONDARY_RETURNED if secondary else "0",
                **_act1_hold_amounts(hold_id),
            },
        )

    def _maybe_receipt_final(self, term_cid: str) -> None:
        parties = self._term_parties.get(term_cid) or {}
        if parties.get("payer") != self._account_id or term_cid in self._receipts_emitted:
            return
        holds = [hold for hold in self._holds if hold.get("term_cid") == term_cid]
        if not holds or any(hold["state"] not in _CLOSED_HOLD_STATES for hold in holds):
            return
        op_id = self._pay_operation_ids.get(term_cid)
        if any(hold["state"] == "COVERAGE_BREACH" for hold in holds):
            # status.py: the payment keeps its stage and gets no final receipt, but nothing is locked any more.
            if op_id in self._operations:
                self._operations[op_id]["exposure"] = []
            return
        self._receipts_emitted.add(term_cid)
        payload: dict[str, Any] = {
            "receipt_digest": ACT1_RECEIPT_DIGEST,
            "payer_net_cost": ACT1_PAYER_NET_COST,
            "payee_amount": ACT1_PRIMARY_PRINCIPAL,
            "term_cid": term_cid,
        }
        if op_id is not None:
            payload["operation_id"] = op_id
        self._append_event(
            "receipt.final",
            operation_id=op_id,
            term_cid=term_cid,
            sender_authority_id=_LEDGER_ISSUER,
            payload=payload,
        )

    def _fresh_commit_observe(self, body: dict[str, Any], term_cid: str, op_id: str) -> None:
        slot = self._observation_slot(term_cid) or "openstay:checkout_v1"
        key = (term_cid, slot)
        existing = self._observations.get(key)
        if existing is None:
            # Minted fixture digest, not a protocol record_digest.
            self._push_first_observation(body, term_cid, op_id, slot, self._next_digest())
            return
        if self._account_id in existing["signers"]:
            return
        existing["signers"].add(self._account_id)
        if len(existing["signers"]) < 2:
            return
        self._emit_hold_settled(term_cid, self._bound_hold_id(term_cid, slot))
        peer = self._linked.get(body["recipient_authority_id"])
        if peer is None:
            return
        peer_existing = peer._observations.get(key)
        if peer_existing is not None and self._account_id not in peer_existing["signers"]:
            peer_existing["signers"].add(self._account_id)
        peer._emit_hold_settled(term_cid, peer._bound_hold_id(term_cid, slot))

    def _fresh_commit_release(self, body: dict[str, Any], term_cid: str) -> None:
        del body
        hold_id = self._refundable_hold_id(term_cid)
        self._emit_hold_released(term_cid, hold_id)
        payer_id = (self._term_parties.get(term_cid) or {}).get("payer")
        payer = self._linked.get(payer_id) if isinstance(payer_id, str) else None
        if payer is None:
            return
        payer._emit_hold_released(term_cid, hold_id)
        payer._maybe_receipt_final(term_cid)

    def _notify_provider_holds_open(self, term_cid: str) -> None:
        if term_cid in self._open_hold_notified:
            return
        parties = self._term_parties.get(term_cid) or {}
        payee = parties.get("payee")
        peer = self._linked.get(payee) if isinstance(payee, str) else None
        if peer is None:
            return
        self._open_hold_notified.add(term_cid)
        peer._ensure_term_holds(term_cid)
        for hold in peer._holds:
            if hold.get("term_cid") != term_cid:
                continue
            peer._append_event(
                "hold.updated",
                operation_id=None,
                term_cid=term_cid,
                sender_authority_id=_LEDGER_ISSUER,
                payload={
                    "hold_id": hold["hold_id"],
                    "state": "OPEN",
                    "term_cid": term_cid,
                    **_act1_hold_amounts(hold["hold_id"]),
                },
            )

    def _fresh_create_sealed(
        self,
        body: dict[str, Any],
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Confirm on the sender. The plaintext and sealed.received live only on the recipient."""
        op_id = self._next_op_id("op-sealed")
        sealed_id = f"sealed-{op_id[:24]}"
        term_cid = body["term_cid"]
        recipient = body["recipient_authority_id"]
        record = {
            "sealed_id": sealed_id,
            "term_cid": term_cid,
            "sender_authority_id": self._account_id,
            "recipient_authority_id": recipient,
            "episode_digest": self._next_digest(),
            "plaintext": copy.deepcopy(body["plaintext"]),
        }
        peer = self._linked.get(recipient)
        if peer is not None:
            peer._sealed[sealed_id] = copy.deepcopy(record)
            peer._append_event(
                "sealed.received",
                operation_id=op_id,
                episode_id=record["episode_digest"],
                term_cid=term_cid,
                sealed_id=sealed_id,
                sender_authority_id=self._account_id,
                payload={
                    "sealed_id": sealed_id,
                    "term_cid": term_cid,
                    "sender_authority_id": self._account_id,
                },
            )
        op_rec = self._confirmed_record(
            op_id=op_id,
            proposal_id=sealed_id,
            action="DELIVER_SEALED",
            intent_digest=self._next_digest(),
            term_cid=term_cid,
        )
        self._operations[op_id] = op_rec
        self._append_event(
            "operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            sealed_id=sealed_id,
            sender_authority_id=self._account_id,
            payload={
                "operation_id": op_id,
                "action_kind": "DELIVER_SEALED",
                "stage": "CONFIRMED",
                "decision": "ALLOW",
            },
        )
        return 202, {
            "sealed_id": sealed_id,
            "operation_id": op_id,
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "CONFIRMED",
            "signer_invoked": True,
        }, json_hdr

    def _fresh_open_sealed(
        self,
        params: dict[str, str],
        raw_path: str,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        sealed_id = params["sealed_id"]
        found = self._sealed.get(sealed_id)
        if found is None or found.get("recipient_authority_id") != self._account_id:
            return self._problem(
                status=404,
                code="NOT_FOUND",
                detail=f"sealed delivery {sealed_id} not found",
                instance=raw_path,
            )
        if not self._term_has_ledger_hold(found["term_cid"]):
            return self._problem(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                detail="cannot open sealed delivery before its hold is finalized on the ledger",
                instance=raw_path,
            )
        headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        return 200, {
            "sealed_id": found["sealed_id"],
            "term_cid": found["term_cid"],
            "sender_authority_id": found["sender_authority_id"],
            "episode_digest": found["episode_digest"],
            "plaintext": copy.deepcopy(found["plaintext"]),
        }, headers

    def _fresh_reconcile_confirmed(
        self,
        op_rec: dict[str, Any],
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        op_rec["decision"] = "ALLOW"
        op_rec["sub_state"] = None
        op_rec["reason_codes"] = []
        op_rec["stage"] = "CONFIRMED"
        op_rec["reconciled"] = True
        op_rec["next_poll_ms"] = None
        self._append_event(
            "operation.updated",
            operation_id=op_rec["operation_id"],
            term_cid=op_rec.get("term_cid"),
            sender_authority_id=self._account_id,
            payload={
                "operation_id": op_rec["operation_id"],
                "action_kind": op_rec["action_kind"],
                "stage": "CONFIRMED",
                "decision": "ALLOW",
                "reconciled": True,
            },
        )
        return 200, copy.deepcopy(op_rec), json_hdr

    def _handle_fresh_draft(
        self,
        body: dict[str, Any],
        json_hdr: dict[str, str],
        *,
        action: str,
        proposal_id: str,
        term_cid: str | None,
        op_id: str,
        intent_digest: str,
    ) -> tuple[int, dict[str, Any], dict[str, str]] | None:
        common = {
            "op_id": op_id,
            "proposal_id": proposal_id,
            "action": action,
            "intent_digest": intent_digest,
            "term_cid": term_cid,
            "json_hdr": json_hdr,
        }
        if self._app_terms_mismatch(body, term_cid):
            return self._deny_draft(**common, reason="TERM_CID_MISMATCH")
        if action == "OBSERVE":
            reason = self._fresh_observe_reason(body, term_cid)
            if reason is not None:
                return self._deny_draft(**common, reason=reason)
        if action == "HOLD_RELEASE":
            reason = self._fresh_release_reason(body, term_cid)
            if reason is not None:
                return self._deny_draft(**common, reason=reason)
        if action == "PAY_HOLD":
            if term_cid not in self._accepted_term_cids:
                return self._deny_draft(**common, reason="TERMS_NOT_PINNED")
            dropped = self._fresh_drop_ack(**common)
            if dropped is not None:
                return dropped
            record = self._confirm_act1_holds(
                op_id,
                proposal_id,
                intent_digest,
                term_cid or "",
                reconciled=False,
                emit_followups=False,
            )
            if term_cid:
                self._pay_operation_ids[term_cid] = op_id
                self._notify_provider_holds_open(term_cid)
            return 200, self._draft_decision_from_op(record), json_hdr
        handled = {"PUBLISH", "QUOTE_OFFER", "DISCOVER", "QUOTE_ACCEPT", "OBSERVE", "HOLD_RELEASE"}
        if action not in handled:
            return None
        dropped = self._fresh_drop_ack(**common)
        if dropped is not None:
            return dropped
        self._store_confirmed(
            op_id=op_id,
            proposal_id=proposal_id,
            action=action,
            intent_digest=intent_digest,
            term_cid=term_cid,
        )
        if action == "PUBLISH" and term_cid is not None and term_cid in self._terms:
            peer = self._linked.get(body["recipient_authority_id"])
            if peer is not None:
                peer.receive_advert(
                    sender_account_id=self._account_id,
                    purpose=body["purpose"],
                    term_cid=term_cid,
                    pinned_row=self._terms[term_cid],
                    terms_record=self._advert_terms(term_cid),
                    operation_id=op_id,
                )
        elif action == "QUOTE_OFFER" and term_cid is not None:
            peer = self._linked.get(body["recipient_authority_id"])
            if peer is not None:
                quote_digest = self._next_digest()
                peer.receive_quote(
                    sender_account_id=self._account_id,
                    purpose=body["purpose"],
                    term_cid=term_cid,
                    quote_payload=self._quote_payload(
                        term_cid=term_cid,
                        purpose=body["purpose"],
                        expires_at=body["expires_at"],
                    ),
                    quote_digest=quote_digest,
                    operation_id=op_id,
                )
        elif action == "QUOTE_ACCEPT" and term_cid is not None:
            self._accepted_term_cids.add(term_cid)
            if term_cid in self._terms:
                self._terms[term_cid]["signed"] = True
            self._note_parties(term_cid, payer=self._account_id, payee=body["recipient_authority_id"])
            self._push_notice_acceptance(body, term_cid, op_id)
        elif action == "OBSERVE" and term_cid is not None:
            self._fresh_commit_observe(body, term_cid, op_id)
        elif action == "HOLD_RELEASE" and term_cid is not None:
            self._fresh_commit_release(body, term_cid)
        record = self._operations[op_id]
        return 200, self._draft_decision_from_op(record), json_hdr

    def _handle_submit_draft(
        self,
        body: dict[str, Any],
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if self.draft_delay_s > 0:
            time.sleep(self.draft_delay_s)
        if self._forced_draft_decisions:
            forced = self._forced_draft_decisions.pop(0)
            status = 200 if forced["decision"] == "DENY" else 202
            return status, forced, json_hdr

        action = body["action_kind"]
        proposal_id = body["proposal_id"]
        term_cid = body["proposed_params"].get("term_cid")
        op_id = self._next_op_id("op-act1")
        intent_digest = self._next_digest()

        allowed = set(self._mandates[0]["allowed_actions"]) if self._mandates else set()
        if action not in allowed:
            reason = "GRANT_RESTRICTED" if action in {"AI_TRAINING", "REDISTRIBUTE"} else "ACTION_NOT_IN_MANDATE"
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "DENY",
                "sub_state": None,
                "reason_codes": [reason],
                "stage": "DENIED",
                "action_intent_digest": intent_digest,
                "term_cid": term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": False,
                "reconciled": False,
                "bom_revision_digest": None,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if self._fresh:
            fresh = self._handle_fresh_draft(
                body,
                json_hdr,
                action=action,
                proposal_id=proposal_id,
                term_cid=term_cid,
                op_id=op_id,
                intent_digest=intent_digest,
            )
            if fresh is not None:
                return fresh

        if action == "PUBLISH":
            rev_digest = self._next_digest()
            app_terms = body["proposed_params"].get("app_terms")
            self._revisions[rev_digest] = {
                "revision_digest": rev_digest,
                "object_id": f"pub-{proposal_id}",
                "spine_class": "EPISODES",
                "compartment": "MESH",
                "purpose": body["purpose"],
                "author_principal": self._account_id,
                "status": "CAPTURED",
                "source_label": "node:published",
                "license_digest": None,
                "supersedes": None,
                "valid_from": "0",
                "valid_to": body["expires_at"],
                "observed_at": self._watermark,
                "recorded_at": self._watermark,
                "payload_digest": self._next_digest(),
                "payload": copy.deepcopy(app_terms["body"]) if app_terms else {},
            }
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": intent_digest,
                "term_cid": term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "operation.updated",
                operation_id=op_id,
                episode_id=rev_digest,
                payload={"stage": "CONFIRMED", "action_kind": "PUBLISH"},
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "QUOTE_OFFER":
            resolved_term = term_cid or ACT1_TERM_CID
            self._watermark = "2"
            self._holds = self._open_act1_holds_list(resolved_term)
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": intent_digest,
                "term_cid": resolved_term,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": ACT1_BOM_DIGEST,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "operation.updated",
                operation_id=op_id,
                term_cid=resolved_term,
                payload={"stage": "CONFIRMED", "action_kind": "QUOTE_OFFER"},
            )
            self._append_event(
                "notice.acceptance",
                operation_id=op_id,
                episode_id=ACT1_QUOTE_EPISODE_DIGEST,
                term_cid=resolved_term,
                sender_authority_id=ACT1_SAM_ACCOUNT,
                payload={
                    "stage": "QUOTE_ACCEPTED",
                    "term_cid": resolved_term,
                    "max_total": ACT1_TOTAL_LOCKED,
                },
            )
            self._append_event(
                "hold.updated",
                operation_id=op_id,
                term_cid=resolved_term,
                checkpoint_seq="1",
                sender_authority_id=ACT1_SAM_ACCOUNT,
                payload={
                    "hold_ids": [ACT1_HOLD_PRIMARY_ID, ACT1_HOLD_SECONDARY_ID],
                    "state": "OPEN",
                    **_act1_hold_amounts(),
                },
            )
            self._append_event(
                "request.sealed_delivery",
                operation_id=op_id,
                episode_id=ACT1_SEALED_REQUEST_EPISODE_DIGEST,
                term_cid=resolved_term,
                sender_authority_id=ACT1_SAM_ACCOUNT,
                deadline="168",
                payload={"recipient_authority_id": ACT1_SAM_ACCOUNT, "term_cid": resolved_term},
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "DELIVER_SEALED":
            resolved_term = term_cid or ACT1_TERM_CID
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": intent_digest,
                "term_cid": resolved_term,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "operation.updated",
                operation_id=op_id,
                term_cid=resolved_term,
                sealed_id=ACT1_SEALED_ID,
                payload={"stage": "CONFIRMED", "action_kind": "DELIVER_SEALED"},
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "DISCOVER":
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": intent_digest,
                "term_cid": None,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "episode.captured",
                operation_id=op_id,
                episode_id=ACT1_OFFER_EPISODE_DIGEST,
                payload={"stage": "DISCOVERY_OFFER", "app_terms": copy.deepcopy(ACT1_DEFAULT_APP_TERMS)},
            )
            self._append_event(
                "operation.updated",
                operation_id=op_id,
                payload={"stage": "CONFIRMED", "action_kind": "DISCOVER"},
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "QUOTE_ACCEPT":
            resolved_term = term_cid or ACT1_TERM_CID
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": intent_digest,
                "term_cid": resolved_term,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": ACT1_BOM_DIGEST,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "notice.acceptance",
                operation_id=op_id,
                episode_id=ACT1_QUOTE_EPISODE_DIGEST,
                term_cid=resolved_term,
                payload={
                    "stage": "QUOTE_ACCEPTED",
                    "term_cid": resolved_term,
                    "max_total": ACT1_TOTAL_LOCKED,
                },
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "PAY_HOLD":
            resolved_term = term_cid or ACT1_TERM_CID
            if self.simulate_lost_ack:
                self._lost_ack_pending_op_id = op_id
                self._budget["unknown_amount"] = ACT1_TOTAL_LOCKED
                self._budget["unknown_amount_display"] = format_stub_display(ACT1_TOTAL_LOCKED)
                self._budget["remaining_amount"] = ACT1_REMAINING_WHILE_LOCKED
                self._budget["remaining_amount_display"] = format_stub_display(ACT1_REMAINING_WHILE_LOCKED)
                self._balances[0]["live"] = ACT1_SPENDABLE_WHILE_LOCKED
                self._balances[0]["live_display"] = format_stub_display(ACT1_SPENDABLE_WHILE_LOCKED)
                op_rec = {
                    "operation_id": op_id,
                    "original_operation_id": op_id,
                    "proposal_id": proposal_id,
                    "action_kind": action,
                    "decision": "INDETERMINATE",
                    "sub_state": "PENDING",
                    "reason_codes": ["EFFECT_UNKNOWN"],
                    "stage": "UNKNOWN",
                    "action_intent_digest": intent_digest,
                    "term_cid": resolved_term,
                    "exposure": [
                        {
                            "asset_id": FIXTURE_ASSET_ID,
                            "exponent": FIXTURE_ASSET_EXPONENT,
                            "amount": ACT1_TOTAL_LOCKED,
                            "amount_display": format_stub_display(ACT1_TOTAL_LOCKED),
                        }
                    ],
                    "receipts": [],
                    "approval": None,
                    "signer_invoked": True,
                    "reconciled": False,
                    "bom_revision_digest": ACT1_BOM_DIGEST,
                    "next_poll_ms": 250,
                }
                self._operations[op_id] = op_rec
                self._append_event(
                    "operation.updated",
                    operation_id=op_id,
                    term_cid=resolved_term,
                    payload={"stage": "UNKNOWN", "reason": "EFFECT_UNKNOWN"},
                )
                return 202, self._draft_decision_from_op(op_rec), json_hdr

            op_rec = self._confirm_act1_holds(op_id, proposal_id, intent_digest, resolved_term, reconciled=False)
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action in {"OBSERVE", "HOLD_RELEASE"}:
            resolved_term = term_cid or ACT1_TERM_CID
            if self.persona.name == "provider":
                return self._handle_provider_settle_or_release(
                    action=action,
                    op_id=op_id,
                    proposal_id=proposal_id,
                    intent_digest=intent_digest,
                    term_cid=resolved_term,
                    json_hdr=json_hdr,
                )
            self._watermark = "96"
            for hold in self._holds:
                if hold["hold_id"] == ACT1_HOLD_PRIMARY_ID:
                    hold["state"] = "SETTLED"
                    hold["live_amount"] = "0"
                    hold["live_amount_display"] = format_stub_display("0")
                elif hold["hold_id"] == ACT1_HOLD_SECONDARY_ID:
                    hold["state"] = "RELEASED"
                    hold["live_amount"] = "0"
                    hold["live_amount_display"] = format_stub_display("0")
            self._budget["spent_amount"] = ACT1_PAYER_NET_COST
            self._budget["spent_amount_display"] = format_stub_display(ACT1_PAYER_NET_COST)
            self._budget["held_amount"] = "0"
            self._budget["held_amount_display"] = format_stub_display("0")
            self._budget["unknown_amount"] = "0"
            self._budget["unknown_amount_display"] = format_stub_display("0")
            self._budget["remaining_amount"] = ACT1_REMAINING_AFTER_SETTLE
            self._budget["remaining_amount_display"] = format_stub_display(ACT1_REMAINING_AFTER_SETTLE)
            self._balances[0]["booked"] = ACT1_SPENDABLE_AFTER_SETTLE
            self._balances[0]["booked_display"] = format_stub_display(ACT1_SPENDABLE_AFTER_SETTLE)
            self._balances[0]["ref_epoch"] = "96"
            self._balances[0]["live"] = ACT1_SPENDABLE_AFTER_SETTLE
            self._balances[0]["live_display"] = format_stub_display(ACT1_SPENDABLE_AFTER_SETTLE)

            receipt = {
                "receipt_digest": ACT1_RECEIPT_DIGEST,
                "accepted_contract_digest": resolved_term,
                "allocation_digest": ACT1_ALLOCATION_DIGEST,
                "status": "ACCEPTED",
                "finality_basis": ACT1_FINALITY_BASIS,
                "checkpoint_seq": "2",
            }
            op_rec = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": proposal_id,
                "action_kind": action,
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "SETTLED",
                "action_intent_digest": intent_digest,
                "term_cid": resolved_term,
                "exposure": [],
                "receipts": [receipt],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": ACT1_BOM_DIGEST,
                "next_poll_ms": None,
            }
            self._operations[op_id] = op_rec
            self._append_event(
                "hold.updated",
                operation_id=op_id,
                term_cid=resolved_term,
                checkpoint_seq="2",
                payload={
                    "hold_id": ACT1_HOLD_PRIMARY_ID,
                    "state": "SETTLED",
                    "payee_amount": ACT1_PRIMARY_PRINCIPAL,
                    "demurrage": ACT1_PRIMARY_DEMURRAGE,
                    "rebate": ACT1_PRIMARY_REBATE,
                    **_act1_hold_amounts(ACT1_HOLD_PRIMARY_ID),
                },
            )
            self._append_event(
                "hold.updated",
                operation_id=op_id,
                term_cid=resolved_term,
                checkpoint_seq="2",
                payload={
                    "hold_id": ACT1_HOLD_SECONDARY_ID,
                    "state": "RELEASED",
                    "demurrage": ACT1_SECONDARY_DEMURRAGE,
                    "returned": ACT1_SECONDARY_RETURNED,
                    **_act1_hold_amounts(ACT1_HOLD_SECONDARY_ID),
                },
            )
            self._append_event(
                "receipt.final",
                operation_id=op_id,
                term_cid=resolved_term,
                checkpoint_seq="2",
                payload={
                    "receipt_digest": ACT1_RECEIPT_DIGEST,
                    "bom_revision_digest": ACT1_BOM_DIGEST,
                    "payer_net_cost": ACT1_PAYER_NET_COST,
                },
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        op_rec = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": proposal_id,
            "action_kind": action,
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "DISPATCHED",
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": None,
            "next_poll_ms": 250,
        }
        self._operations[op_id] = op_rec
        return 202, self._draft_decision_from_op(op_rec), json_hdr

    def _handle_provider_settle_or_release(
        self,
        *,
        action: str,
        op_id: str,
        proposal_id: str,
        intent_digest: str,
        term_cid: str,
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if not self._holds:
            self._holds = self._open_act1_holds_list(term_cid)

        receipt = {
            "receipt_digest": ACT1_RECEIPT_DIGEST,
            "accepted_contract_digest": term_cid,
            "allocation_digest": ACT1_ALLOCATION_DIGEST,
            "status": "ACCEPTED",
            "finality_basis": ACT1_FINALITY_BASIS,
            "checkpoint_seq": "2",
        }
        if action == "OBSERVE":
            self._watermark = "72"
            for hold in self._holds:
                if hold["hold_id"] == ACT1_HOLD_PRIMARY_ID:
                    hold["state"] = "SETTLED"
                    hold["live_amount"] = "0"
                    hold["live_amount_display"] = format_stub_display("0")
            self._balances[0]["booked"] = ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE
            self._balances[0]["booked_display"] = format_stub_display(ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE)
            self._balances[0]["ref_epoch"] = "72"
            self._balances[0]["live"] = ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE
            self._balances[0]["live_display"] = format_stub_display(ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE)
            self._append_event(
                "hold.updated",
                operation_id=op_id,
                term_cid=term_cid,
                checkpoint_seq="2",
                payload={
                    "hold_id": ACT1_HOLD_PRIMARY_ID,
                    "state": "SETTLED",
                    "payee_amount": ACT1_PRIMARY_PRINCIPAL,
                    "demurrage": ACT1_PRIMARY_DEMURRAGE,
                    "rebate": ACT1_PRIMARY_REBATE,
                    **_act1_hold_amounts(ACT1_HOLD_PRIMARY_ID),
                },
            )
            self._append_event(
                "receipt.final",
                operation_id=op_id,
                term_cid=term_cid,
                checkpoint_seq="2",
                payload={
                    "receipt_digest": ACT1_RECEIPT_DIGEST,
                    "bom_revision_digest": ACT1_BOM_DIGEST,
                    "payee_amount": ACT1_PRIMARY_PRINCIPAL,
                },
            )
        else:
            # HOLD_RELEASE releases the secondary hold (and settles primary if not yet settled).
            self._watermark = "96"
            for hold in self._holds:
                if hold["hold_id"] == ACT1_HOLD_SECONDARY_ID:
                    hold["state"] = "RELEASED"
                    hold["live_amount"] = "0"
                    hold["live_amount_display"] = format_stub_display("0")
            self._append_event(
                "hold.updated",
                operation_id=op_id,
                term_cid=term_cid,
                checkpoint_seq="2",
                payload={
                    "hold_id": ACT1_HOLD_SECONDARY_ID,
                    "state": "RELEASED",
                    "demurrage": ACT1_SECONDARY_DEMURRAGE,
                    "returned": ACT1_SECONDARY_RETURNED,
                    **_act1_hold_amounts(ACT1_HOLD_SECONDARY_ID),
                },
            )
            self._append_event(
                "receipt.final",
                operation_id=op_id,
                term_cid=term_cid,
                checkpoint_seq="2",
                payload={
                    "receipt_digest": ACT1_RECEIPT_DIGEST,
                    "bom_revision_digest": ACT1_BOM_DIGEST,
                    "payer_net_cost": ACT1_PAYER_NET_COST,
                },
            )

        op_rec = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": proposal_id,
            "action_kind": action,
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "SETTLED",
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [receipt],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": ACT1_BOM_DIGEST,
            "next_poll_ms": None,
        }
        self._operations[op_id] = op_rec
        return 200, self._draft_decision_from_op(op_rec), json_hdr

    def _confirm_act1_holds(
        self,
        op_id: str,
        proposal_id: str,
        intent_digest: str,
        term_cid: str,
        *,
        reconciled: bool,
        emit_followups: bool = True,
    ) -> dict[str, Any]:
        self._watermark = "2"
        if self._budget is not None:
            self._budget["unknown_amount"] = "0"
            self._budget["unknown_amount_display"] = format_stub_display("0")
            self._budget["held_amount"] = ACT1_TOTAL_LOCKED
            self._budget["held_amount_display"] = format_stub_display(ACT1_TOTAL_LOCKED)
            self._budget["remaining_amount"] = ACT1_REMAINING_WHILE_LOCKED
            self._budget["remaining_amount_display"] = format_stub_display(ACT1_REMAINING_WHILE_LOCKED)
        self._balances[0]["booked"] = ACT1_SPENDABLE_WHILE_LOCKED
        self._balances[0]["booked_display"] = format_stub_display(ACT1_SPENDABLE_WHILE_LOCKED)
        self._balances[0]["ref_epoch"] = "2"
        self._balances[0]["live"] = ACT1_SPENDABLE_WHILE_LOCKED
        self._balances[0]["live_display"] = format_stub_display(ACT1_SPENDABLE_WHILE_LOCKED)
        self._holds = self._open_act1_holds_list(term_cid)
        op_rec = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": proposal_id,
            "action_kind": "PAY_HOLD",
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "CONFIRMED",
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": [
                {
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "amount": ACT1_TOTAL_LOCKED,
                    "amount_display": format_stub_display(ACT1_TOTAL_LOCKED),
                }
            ],
            "receipts": [],
            "approval": None,
            "signer_invoked": True,
            "reconciled": reconciled,
            "bom_revision_digest": ACT1_BOM_DIGEST,
            "next_poll_ms": None,
        }
        self._operations[op_id] = op_rec
        # Fresh mode records the dispatch shape. Legacy recordings keep the short payload.
        if self._fresh:
            updated_payload: dict[str, Any] = {
                "operation_id": op_id,
                "action_kind": "PAY_HOLD",
                "stage": "CONFIRMED",
                "decision": "ALLOW",
                "reconciled": reconciled,
            }
        else:
            updated_payload = {"stage": "CONFIRMED", "reconciled": reconciled}
        self._append_event(
            "operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            checkpoint_seq="1",
            sender_authority_id=self._account_id if self._fresh else None,
            payload=updated_payload,
        )
        self._append_event(
            "hold.updated",
            operation_id=op_id,
            term_cid=term_cid,
            checkpoint_seq="1",
            payload={
                "hold_ids": [ACT1_HOLD_PRIMARY_ID, ACT1_HOLD_SECONDARY_ID],
                "state": "OPEN",
                **_act1_hold_amounts(),
            },
        )
        # The door code and the checkout ask are not part of PAY_HOLD on the node.
        # Legacy recordings still emit them here so older app tests keep their feed.
        if emit_followups:
            self._append_event(
                "sealed.received",
                operation_id=op_id,
                term_cid=term_cid,
                sealed_id=ACT1_SEALED_ID,
                payload={"sealed_id": ACT1_SEALED_ID},
            )
            self._append_event(
                "request.observation",
                operation_id=op_id,
                episode_id=ACT1_OBSERVATION_REQUEST_EPISODE_DIGEST,
                term_cid=term_cid,
                sender_authority_id=ACT1_ALEX_ACCOUNT,
                deadline="168",
                payload={"term_cid": term_cid, "slot": "openstay:checkout_v1"},
            )
        return op_rec

    def _handle_reconcile(
        self,
        operation_id: str,
        raw_path: str,
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        op_rec = self._operations.get(operation_id)
        if op_rec is None:
            return self._problem(
                status=404,
                code="NOT_FOUND",
                detail=f"unknown operation {operation_id}",
                instance=raw_path,
            )
        if op_rec["stage"] != "UNKNOWN":
            return 200, copy.deepcopy(op_rec), json_hdr
        # A lost ack on anything other than PAY_HOLD only flips that operation.
        # PAY_HOLD still opens the holds, without delivering the door code in fresh mode.
        if self._fresh and op_rec["action_kind"] != "PAY_HOLD":
            return self._fresh_reconcile_confirmed(op_rec, json_hdr)
        op_rec = self._confirm_act1_holds(
            operation_id,
            op_rec["proposal_id"],
            op_rec["action_intent_digest"],
            op_rec["term_cid"] or ACT1_TERM_CID,
            reconciled=True,
            emit_followups=not self._fresh,
        )
        if self._fresh:
            term_cid = op_rec["term_cid"]
            if term_cid:
                self._pay_operation_ids[term_cid] = operation_id
                self._notify_provider_holds_open(term_cid)
        return 200, copy.deepcopy(op_rec), json_hdr

    def _handle_redeliver(
        self,
        operation_id: str,
        body: dict[str, Any],
        raw_path: str,
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        op_rec = self._operations.get(operation_id)
        if op_rec is not None and body["intent_digest"] != op_rec["action_intent_digest"]:
            return self._problem(
                status=409,
                code="REVISION_CONFLICT",
                detail="intent_digest is not the intent of this operation",
                operation_id=operation_id,
                instance=raw_path,
            )
        # The stub always applied the first copy, so the second one finds its recorded effect.
        return self._handle_reconcile(operation_id, raw_path, json_hdr)

    @staticmethod
    def _draft_decision_from_op(op_rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "operation_id": op_rec["operation_id"],
            "original_operation_id": op_rec["original_operation_id"],
            "proposal_id": op_rec["proposal_id"],
            "decision": op_rec["decision"],
            "sub_state": op_rec["sub_state"],
            "reason_codes": list(op_rec["reason_codes"]),
            "stage": op_rec["stage"],
            "action_intent_digest": op_rec["action_intent_digest"],
            "term_cid": op_rec["term_cid"],
            "approval": copy.deepcopy(op_rec["approval"]),
            "signer_invoked": op_rec["signer_invoked"],
            "bom_revision_digest": op_rec["bom_revision_digest"],
            "next_poll_ms": op_rec["next_poll_ms"],
        }


def build_act1_stub_node(
    *,
    simulate_lost_ack: bool = True,
    persona: str | StubPersona = "payer",
    account_id: str | None = None,
    node_id: str | None = None,
    mandate_actions: Sequence[str] | None = None,
    start_mode: str = "legacy",
) -> StubNode:
    """Create a stub node. ``legacy`` is the pre-loaded recording; ``fresh`` starts empty."""
    return StubNode(
        simulate_lost_ack=simulate_lost_ack,
        persona=persona,
        account_id=account_id,
        node_id=node_id,
        mandate_actions=mandate_actions,
        start_mode=start_mode,
    )


def build_act1_provider_stub_node(*, start_mode: str = "legacy") -> StubNode:
    """Create a stub node for the provider persona. ``fresh`` starts with no mandate or terms."""
    return StubNode(simulate_lost_ack=False, persona="provider", start_mode=start_mode)


__all__ = [
    "DEFAULT_SNAPSHOT_PATH",
    "InjectedProblem",
    "StubNode",
    "StubToken",
    "StubTransport",
    "build_act1_provider_stub_node",
    "build_act1_stub_node",
]

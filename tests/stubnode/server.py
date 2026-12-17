"""Recorded in-process Local Agent API v1 stub node for application and SDK tests.

Validates every inbound request and outbound response directly against the
committed OpenAPI snapshot, imports nothing from ``protocol/``, and scripts
the full Act 1 sequence (discovery, pinned terms/quote, hold with lost
acknowledgement -> UNKNOWN -> reconcile, sealed delivery, checkout/settlement).
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx

from tests.stubnode.act1 import (
    ACT1_ALEX_ACCOUNT,
    ACT1_ALLOCATION_DIGEST,
    ACT1_APP_SCHEMA_CID,
    ACT1_BOM_DIGEST,
    ACT1_DEFAULT_APP_TERMS,
    ACT1_DEFAULT_PROTOCOL_TERMS,
    ACT1_FINALITY_BASIS,
    ACT1_HOLD_PREVIEWS,
    ACT1_HOLD_PRIMARY_ID,
    ACT1_HOLD_SECONDARY_ID,
    ACT1_INITIAL_SPENDABLE,
    ACT1_MANDATE_APPROVAL_DIGEST,
    ACT1_MANDATE_LIMIT,
    ACT1_NODE_ID,
    ACT1_OFFER_EPISODE_DIGEST,
    ACT1_OPENAPI_DIGEST,
    ACT1_OWNER_CONSOLE_BASE,
    ACT1_PAYER_NET_COST,
    ACT1_PRIMARY_CARRY,
    ACT1_PRIMARY_DEMURRAGE,
    ACT1_PRIMARY_LOCKED,
    ACT1_PRIMARY_PRINCIPAL,
    ACT1_PRIMARY_REBATE,
    ACT1_QUOTE_EPISODE_DIGEST,
    ACT1_RECEIPT_DIGEST,
    ACT1_REMAINING_AFTER_SETTLE,
    ACT1_REMAINING_WHILE_LOCKED,
    ACT1_SAM_ACCOUNT,
    ACT1_SEALED_EPISODE_DIGEST,
    ACT1_SEALED_ID,
    ACT1_SEALED_PLAINTEXT,
    ACT1_SECONDARY_CARRY,
    ACT1_SECONDARY_DEMURRAGE,
    ACT1_SECONDARY_LOCKED,
    ACT1_SECONDARY_PRINCIPAL,
    ACT1_SECONDARY_RETURNED,
    ACT1_SPENDABLE_AFTER_SETTLE,
    ACT1_SPENDABLE_WHILE_LOCKED,
    ACT1_TERM_CID,
    ACT1_TOTAL_LOCKED,
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    act1_bom_manifest,
    act1_mandate_summary,
    fixture_digest,
)
from tests.stubnode.validator import MatchedOperation, OpenApiValidator, SchemaValidationError

PROBLEM_MEDIA_TYPE = "application/problem+json"
DEFAULT_SNAPSHOT_PATH = (
    Path(__file__).resolve().parents[2]
    / "sdk"
    / "wwaa_app_sdk"
    / "openapi"
    / "local_agent_api.v1.openapi.json"
)


@dataclass(frozen=True)
class StubToken:
    """One bearer token recognised by the stub node."""

    token: str
    app_id: str
    capabilities: tuple[str, ...]
    account_id: str = ACT1_SAM_ACCOUNT
    node_id: str = ACT1_NODE_ID


@dataclass(frozen=True)
class InjectedProblem:
    """One-shot or persistent problem+json error injected for testing."""

    status: int
    code: str
    detail: str
    title: str | None = None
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


class StubNode:
    """In-process, snapshot-validated Local Agent API v1 stub node.

    Pre-populated with the Act 1 story fixtures and scripted transitions so
    application and SDK tests can drive the complete Act 1 flow offline
    without any protocol code.
    """

    def __init__(
        self,
        *,
        snapshot_path: Path | None = None,
        tokens: list[StubToken] | None = None,
        simulate_lost_ack: bool = True,
    ) -> None:
        path = snapshot_path or DEFAULT_SNAPSHOT_PATH
        self.validator = OpenApiValidator.from_file(path)
        self.simulate_lost_ack = simulate_lost_ack

        default_tokens = [
            StubToken(
                token="stub-token-full",
                app_id="wwaaa-client-app",
                capabilities=("read", "draft", "ingest", "sealed.open"),
            ),
            StubToken(
                token="stub-token-readonly",
                app_id="readonly-app",
                capabilities=("read",),
            ),
            StubToken(
                token="stub-token-no-sealed",
                app_id="no-sealed-app",
                capabilities=("read", "draft", "ingest"),
            ),
        ]
        self._tokens: dict[str, StubToken] = {t.token: t for t in (tokens or default_tokens)}
        self.token = (tokens[0].token if tokens else default_tokens[0].token)

        self._account_id = ACT1_SAM_ACCOUNT
        self._node_id = ACT1_NODE_ID
        self._policy_epoch = "1"
        self._watermark = "1"

        self._seq = 0
        self._op_counter = 0
        self._digest_counter = 0x70
        self._events: list[dict[str, Any]] = []
        self._idempotency: dict[tuple[str, str, str], tuple[str, int, dict[str, Any], dict[str, str]]] = {}
        self._injected_errors: dict[str, InjectedProblem] = {}
        self._forced_draft_decisions: list[dict[str, Any]] = []

        self._mandates: list[dict[str, Any]] = [act1_mandate_summary()]
        self._budget: dict[str, Any] = {
            "budget_authority_id": "budget-act1",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "limit_amount": ACT1_MANDATE_LIMIT,
            "spent_amount": "0",
            "held_amount": "0",
            "unknown_amount": "0",
            "remaining_amount": ACT1_MANDATE_LIMIT,
        }
        self._balances: list[dict[str, Any]] = [
            {
                "account_ref": f"spendable:{ACT1_SAM_ACCOUNT}",
                "kind": "spendable",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "booked": ACT1_INITIAL_SPENDABLE,
                "ref_epoch": "0",
                "live": ACT1_INITIAL_SPENDABLE,
            }
        ]
        self._holds: list[dict[str, Any]] = []
        self._terms: dict[str, dict[str, Any]] = {}
        self._app_schemas: dict[str, dict[str, Any]] = {
            ACT1_APP_SCHEMA_CID: {"type": "object", "title": "OpenStayAppTerms"},
        }
        self._operations: dict[str, dict[str, Any]] = {}
        self._approvals: dict[str, dict[str, Any]] = {}
        self._revisions: dict[str, dict[str, Any]] = {}
        self._promotion_proposals: dict[str, dict[str, Any]] = {}
        self._boms: dict[str, dict[str, Any]] = {ACT1_BOM_DIGEST: act1_bom_manifest()}
        self._sealed: dict[str, dict[str, Any]] = {}
        self._bundles: dict[str, dict[str, Any]] = {}
        self._lost_ack_pending_op_id: str | None = None
        self.request_log: list[tuple[str, str, int]] = []

        self._seed_act1_state()

    def _seed_act1_state(self) -> None:
        self._terms[ACT1_TERM_CID] = {
            "term_cid": ACT1_TERM_CID,
            "hash_suite": "shake256-512",
            "protocol_terms": copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS),
            "app_terms": copy.deepcopy(ACT1_DEFAULT_APP_TERMS),
            "all_in_total": {
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "amount": ACT1_TOTAL_LOCKED,
            },
            "hold_previews": copy.deepcopy(ACT1_HOLD_PREVIEWS),
            "signed": True,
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

    def transport(self) -> StubTransport:
        """Return a synchronous ``httpx.BaseTransport`` bound to this stub node."""
        return StubTransport(self)

    def inject_error(
        self,
        operation_id: str,
        *,
        status: int,
        code: str,
        detail: str,
        title: str | None = None,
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
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._seq += 1
        event = {
            "seq": str(self._seq),
            "event_id": f"evt-{self._seq}",
            "kind": kind,
            "operation_id": operation_id,
            "episode_id": episode_id,
            "term_cid": term_cid,
            "sealed_id": sealed_id,
            "verification": {
                "verified": True,
                "sender_authority_id": sender_authority_id or ACT1_ALEX_ACCOUNT,
                "policy_epoch": self._policy_epoch,
                "checkpoint_seq": checkpoint_seq,
            },
            "deadline": None,
            "payload": copy.deepcopy(payload or {}),
        }
        self._events.append(event)
        return event

    def _problem(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        instance: str,
        title: str | None = None,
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
            "operation_id": operation_id,
            "retryable": retryable,
            "evidence_ref": evidence_ref,
        }
        return status, body, {"Content-Type": PROBLEM_MEDIA_TYPE}

    def handle_httpx_request(self, request: httpx.Request) -> httpx.Response:
        """Validate, dispatch, and response-validate one ``httpx.Request``."""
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
        if has_body:
            try:
                parsed_body = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                status, body, headers = self._problem(
                    status=400,
                    code="SCHEMA_INVALID",
                    detail=f"malformed JSON body: {exc}",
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

        # Injected error check (after auth + schema validation).
        injected = self._injected_errors.get(matched.operation_id)
        if injected is not None:
            if injected.once:
                self._injected_errors.pop(matched.operation_id, None)
            status, body, headers = self._problem(
                status=injected.status,
                code=injected.code,
                detail=injected.detail,
                title=injected.title,
                operation_id=injected.operation_id,
                retryable=injected.retryable,
                evidence_ref=injected.evidence_ref,
                instance=raw_path,
            )
            return self._finish(matched, status, body, headers, raw_path)

        # Idempotency check for POST operations.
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
            return 200, {
                "account_id": self._account_id,
                "node_id": self._node_id,
                "policy_epoch": self._policy_epoch,
                "watermark": self._watermark,
                "mandates": copy.deepcopy(self._mandates),
                "budgets": [copy.deepcopy(self._budget)],
            }, json_hdr

        if op == "get_balances":
            return 200, {
                "account_id": self._account_id,
                "watermark": self._watermark,
                "balances": copy.deepcopy(self._balances),
            }, json_hdr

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
            pterms = body["protocol_terms"]
            is_act1_default = (
                pterms["price"] == ACT1_PRIMARY_PRINCIPAL and len(pterms.get("holds", [])) == 2
            )
            term_cid = ACT1_TERM_CID if is_act1_default else self._next_digest()
            previews = (
                copy.deepcopy(ACT1_HOLD_PREVIEWS)
                if is_act1_default
                else [
                    {
                        "hold_id": h["hold_id"],
                        "principal_amount": h["amount"],
                        "carry_amount": "0",
                        "locked_amount": h["amount"],
                        "max_hold_epochs": h["max_hold_epochs"],
                    }
                    for h in pterms.get("holds", [])
                ]
            )
            all_in = ACT1_TOTAL_LOCKED if is_act1_default else pterms["price"]
            pinned = {
                "term_cid": term_cid,
                "hash_suite": "shake256-512",
                "protocol_terms": copy.deepcopy(pterms),
                "app_terms": copy.deepcopy(body["app_terms"]),
                "all_in_total": {
                    "asset_id": pterms["asset_id"],
                    "exponent": pterms["exponent"],
                    "amount": all_in,
                },
                "hold_previews": previews,
                "signed": True,
            }
            self._terms[term_cid] = pinned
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
            return 202, copy.deepcopy(rec), json_hdr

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

        return self._problem(
            status=501,
            code="NOT_IMPLEMENTED",
            detail=f"stub does not implement {op}",
            instance=raw_path,
        )

    def _handle_submit_draft(
        self,
        body: dict[str, Any],
        json_hdr: dict[str, str],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if self._forced_draft_decisions:
            forced = self._forced_draft_decisions.pop(0)
            status = 200 if forced["decision"] == "DENY" else 202
            return status, forced, json_hdr

        action = body["action_kind"]
        proposal_id = body["proposal_id"]
        term_cid = body["proposed_params"].get("term_cid")
        op_id = self._next_op_id("op-act1")
        intent_digest = self._next_digest()

        # Out-of-mandate actions (e.g. TRANSFER, AI_TRAINING, REDISTRIBUTE) are denied with 0 signer calls.
        allowed = set(self._mandates[0]["allowed_actions"])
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
                payload={"stage": "QUOTE_ACCEPTED", "term_cid": resolved_term},
            )
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action == "PAY_HOLD":
            resolved_term = term_cid or ACT1_TERM_CID
            if self.simulate_lost_ack:
                self._lost_ack_pending_op_id = op_id
                self._budget["unknown_amount"] = ACT1_TOTAL_LOCKED
                self._budget["remaining_amount"] = ACT1_REMAINING_WHILE_LOCKED
                self._balances[0]["live"] = ACT1_SPENDABLE_WHILE_LOCKED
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

            # Immediate confirmation path when lost-ack simulation is disabled.
            op_rec = self._confirm_act1_holds(op_id, proposal_id, intent_digest, resolved_term, reconciled=False)
            return 200, self._draft_decision_from_op(op_rec), json_hdr

        if action in {"OBSERVE", "HOLD_RELEASE"}:
            resolved_term = term_cid or ACT1_TERM_CID
            self._watermark = "96"
            for hold in self._holds:
                if hold["hold_id"] == ACT1_HOLD_PRIMARY_ID:
                    hold["state"] = "SETTLED"
                    hold["live_amount"] = "0"
                elif hold["hold_id"] == ACT1_HOLD_SECONDARY_ID:
                    hold["state"] = "RELEASED"
                    hold["live_amount"] = "0"
            self._budget["spent_amount"] = ACT1_PAYER_NET_COST
            self._budget["held_amount"] = "0"
            self._budget["unknown_amount"] = "0"
            self._budget["remaining_amount"] = ACT1_REMAINING_AFTER_SETTLE
            self._balances[0]["booked"] = ACT1_SPENDABLE_AFTER_SETTLE
            self._balances[0]["ref_epoch"] = "96"
            self._balances[0]["live"] = ACT1_SPENDABLE_AFTER_SETTLE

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

    def _confirm_act1_holds(
        self,
        op_id: str,
        proposal_id: str,
        intent_digest: str,
        term_cid: str,
        *,
        reconciled: bool,
    ) -> dict[str, Any]:
        self._watermark = "2"
        self._budget["unknown_amount"] = "0"
        self._budget["held_amount"] = ACT1_TOTAL_LOCKED
        self._budget["remaining_amount"] = ACT1_REMAINING_WHILE_LOCKED
        self._balances[0]["booked"] = ACT1_SPENDABLE_WHILE_LOCKED
        self._balances[0]["ref_epoch"] = "2"
        self._balances[0]["live"] = ACT1_SPENDABLE_WHILE_LOCKED
        self._holds = [
            {
                "hold_id": ACT1_HOLD_PRIMARY_ID,
                "term_cid": term_cid,
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "principal_amount": ACT1_PRIMARY_PRINCIPAL,
                "carry_amount": ACT1_PRIMARY_CARRY,
                "locked_amount": ACT1_PRIMARY_LOCKED,
                "live_amount": ACT1_PRIMARY_LOCKED,
                "state": "OPEN",
                "max_hold_epochs": "168",
                "frozen_slices": [],
            },
            {
                "hold_id": ACT1_HOLD_SECONDARY_ID,
                "term_cid": term_cid,
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "principal_amount": ACT1_SECONDARY_PRINCIPAL,
                "carry_amount": ACT1_SECONDARY_CARRY,
                "locked_amount": ACT1_SECONDARY_LOCKED,
                "live_amount": ACT1_SECONDARY_LOCKED,
                "state": "OPEN",
                "max_hold_epochs": "168",
                "frozen_slices": [],
            },
        ]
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
        self._append_event(
            "operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            checkpoint_seq="1",
            payload={"stage": "CONFIRMED", "reconciled": reconciled},
        )
        self._append_event(
            "hold.updated",
            operation_id=op_id,
            term_cid=term_cid,
            checkpoint_seq="1",
            payload={"hold_ids": [ACT1_HOLD_PRIMARY_ID, ACT1_HOLD_SECONDARY_ID], "state": "OPEN"},
        )
        # Sealed delivery notification carries ONLY sealed_id, never plaintext.
        self._append_event(
            "sealed.received",
            operation_id=op_id,
            term_cid=term_cid,
            sealed_id=ACT1_SEALED_ID,
            payload={"sealed_id": ACT1_SEALED_ID},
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
        if op_rec["stage"] == "UNKNOWN":
            op_rec = self._confirm_act1_holds(
                operation_id,
                op_rec["proposal_id"],
                op_rec["action_intent_digest"],
                op_rec["term_cid"] or ACT1_TERM_CID,
                reconciled=True,
            )
        return 200, copy.deepcopy(op_rec), json_hdr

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


def build_act1_stub_node(*, simulate_lost_ack: bool = True) -> StubNode:
    """Create a fresh stub node pre-loaded with the Act 1 recorded scenario."""
    return StubNode(simulate_lost_ack=simulate_lost_ack)


__all__ = [
    "DEFAULT_SNAPSHOT_PATH",
    "InjectedProblem",
    "StubNode",
    "StubToken",
    "StubTransport",
    "build_act1_stub_node",
]

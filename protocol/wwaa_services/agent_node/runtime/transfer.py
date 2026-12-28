"""Transfer one active disputed contract under a cold-approved writer change."""
from __future__ import annotations

import base64
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker.budget import BudgetKey, BudgetLedger, BudgetReservation
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.wwap import pin

from wwaa_services.agent_node.api_contract import (
    CLOSED_HOLD_STATES,
    ApiProblemError,
    BundleExportRequest,
    BundleImportReport,
    BundleImportRequest,
    BundleResponse,
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
)
from wwaa_services.agent_node.runtime.border_intake import compute_terms_previews

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

SOCKET = Path("/run/wwaa-verify2/verify2.sock")


def _hash(kind: str, value: dict[str, Any]) -> str:
    return digest_text(record_digest(kind, value))


def _require(condition: object, detail: str) -> None:
    if not condition:
        raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, detail)


def _state(engine: AgentNodeEngine, caller: CallerAuth) -> dict[str, Any]:
    engine.status.sync_holds_and_clock()
    status = engine.status.get_account_status(engine.account_id)
    store = engine.store
    active = []
    for row in store.list_known_holds():
        if row["payer_account_id"] != engine.account_id or row["state"] in CLOSED_HOLD_STATES:
            continue
        hold = engine.ledger.get_ledger_hold(row["hold_id"])
        if hold.state in {"OPEN", "FROZEN"}:
            active.append((row, hold))
    _require(len(active) == 1 and active[0][1].frozen_slices, "expected one active disputed hold")
    row, hold = active[0]
    op = store.get_operation(row["operation_id"])
    _require(op and op["dispatched_envelope"] and op["term_cid"] == hold.term_cid, "missing original dispatch")
    assert op is not None
    env = op["dispatched_envelope"]
    md = env["att"][0]["ctx"]["mandate_digest"]
    mandate = next((m for m in store.list_mandates(registered_only=True) if m["mandate_digest"] == md), None)
    _require(mandate, "missing original registered mandate")
    assert mandate is not None
    body = mandate["body"]
    _require("EXPORT_STATE" in body["allowed_actions"], "export outside mandate")
    gate, _, ledger_epoch, *_ = engine.gate_runner.evaluate_only(DraftIntentRequest(
        proposal_id="export-" + hold.hold_id[:100], action_kind=ActionKind.EXPORT_STATE,
        purpose="action:export_state", data_scope=list(body["data_scope"]),
        recipient_authority_id=row["payee_account_id"], proposed_params=DraftProposedParams(),
        expires_at=body["expires_at"],
    ))
    _require(gate.decision is Decision.ALLOW, "export gate refused")
    # Nothing of these operations was sent, and the new client must not find them. The budgets are
    # read afterwards, because each of them may give back a reservation.
    engine.gate_runner.end_unsent_operations(ledger_epoch, every=ReasonCode.WRITER_FENCED)
    principal = engine.get_principal(caller)
    budget = next((b for b in principal.budgets if b.budget_authority_id == body["budget_authority_id"]
                   and b.asset_id == hold.asset_id), None)
    reservation = op.get("budget_reservation") or {}
    _require(budget and not int(budget.unknown_amount)
             and budget.held_amount == hold.locked_amount == reservation.get("amount")
             and reservation.get("term_cid") == hold.term_cid
             and reservation.get("budget_authority_id") == budget.budget_authority_id,
             "the active reservation does not match the hold")
    assert budget is not None
    unfinished = [o for o in store.list_operations(limit=1000) if o["stage"] in {"RESERVED", "DISPATCHED", "UNKNOWN"}]
    _require(all(o["operation_id"] == op["operation_id"] for o in unfinished),
             "another unsettled operation would be excluded")
    balances = engine.ledger.get_ledger_account(engine.account_id)
    _require(balances.checkpoint_seq == status.checkpoint_seq, "checkpoint changed during export")
    summary = validate("active_state.summary", {
        "schema": "wwaa-poc/active_state.summary/1",
        "balances": [b.model_dump(include={"asset_id", "account_ref", "booked", "ref_epoch"})
                     for b in balances.accounts],
        "holds": [{"hold_id": hold.hold_id, "asset_id": hold.asset_id, "exponent": hold.exponent,
                   "amount": hold.principal_amount, "state": "FROZEN"}],
        "frozen_slices": [s.model_dump() for s in hold.frozen_slices],
        "liabilities": [{"account_ref": hold.hold_account, "asset_id": hold.asset_id, "amount": hold.live_amount}],
        "pending_operation_ids": [],
        "unknown_operation_ids": [o["operation_id"] for o in unfinished],
        "watermark": status.checkpoint_seq,
        "term_cids": [hold.term_cid], "mandate_digests": [md], "approval_digests": [md],
        "receipt_digests": [r["receipt_digest"] for r in op["receipts"]],
        "operations": [{"operation_id": op["operation_id"], "stage": op["stage"],
                        "idem_key": store.draft_key(op["operation_id"]) or "idem-" + op["operation_id"][:64]}],
        "carry_anchors": [{"hold_id": hold.hold_id, "amount": hold.carry_amount, "anchor_digest": hold.term_cid}],
        "budget_state": budget.model_dump(include={
            "budget_authority_id", "asset_id", "exponent", "spent_amount", "held_amount", "remaining_amount"
        }),
        "unresolved_effects_digest": digest_text(digest(tag_for("ledger.transaction"), dumps([hold.hold_id]))),
    })
    return {
        "summary": summary, "terms": [env["payload"]], "envelope": env,
        "mandate": {"body": body, "signature": mandate["signature"]},
    }


def prepare(engine: AgentNodeEngine, caller: CallerAuth, request: BundleExportRequest) -> BundleResponse:
    target = next((r for r in engine.genesis.runtimes.values() if r.is_standby
                   and r.node_id == request.target_node_id and r.delegate_key_id == request.target_delegate_key_id), None)
    _require(target and not engine._standby, "unknown standby runtime or mismatched delegate")
    assert target is not None
    # Both verifiers of the bundle start from the keys of genesis. Say so first: after an update
    # the old mandate is void too, and "export gate refused" would send the owner for a new one.
    update = engine.status.get_account_status(engine.account_id).active_update
    _require(update is None, "a transfer is possible only before the account's first policy update")
    snapshot = _state(engine, caller)
    summary = snapshot["summary"]
    status = engine.status.get_account_status(engine.account_id)
    _require(status.checkpoint_seq == summary["watermark"], "checkpoint changed during export")
    epoch = engine.status.current_ledger_epoch(allow_cached=True)
    policy = status.policy_state
    rebind = validate("client.rebind", {
        "schema": "wwaa-poc/client.rebind/1", "account_id": engine.account_id,
        "expected_policy_epoch": policy["policy_epoch"], "policy_epoch": str(int(policy["policy_epoch"]) + 1),
        "new_delegate_key_id": target.delegate_key_id, "target_kem_key_id": target.kem_key.key_id,
        "writer_fence": _hash("active_state.summary", summary),
        "predecessor_update_digest": policy.get("predecessor_update_digest"),
        "unresolved_effects_digest": summary["unresolved_effects_digest"],
    })
    bid = "exit-" + _hash("client.rebind", rebind)[5:61]
    with engine.store.write_tx():
        handoff = engine.approvals.create_policy_update_request(
            kind="CLIENT_REBIND", policy_update_body=rebind, expires_at=str(epoch + 24),
        )
        engine.store.set_meta("snapshot:" + bid, dumps(snapshot).decode())
        engine.store.save_bundle({
            "bundle_id": bid, "direction": "EXPORT", "status": "NEEDS_APPROVAL",
            "approval_request_digest": handoff.approval_request_digest, "recorded_epoch": epoch,
        })
    return BundleResponse(bundle_id=bid, direction="EXPORT", status="NEEDS_APPROVAL", approval=handoff)


def finish(engine: AgentNodeEngine, row: dict[str, Any]) -> None:
    from wwaa_services.agent_node.runtime.bundle_checks import build_bundle

    approval = engine.store.get_approval(row["approval_request_digest"])
    if approval and approval["status"] == "PENDING":
        # Recover a dropped owner-to-node delivery without asking the cold
        # device to sign another policy change. Use the same signature and
        # request checks as a normal owner-console delivery.
        from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission

        status = engine.status.get_account_status(engine.account_id, respect_pause=False)
        proof = status.active_rebind
        if (proof and proof["type"] == "client.rebind" and len(proof["att"]) == 1
                and proof["payload"]["writer_fence"] == status.active_writer_fence
                and _hash("client.rebind", proof["payload"]) == approval["canonical_payload_digest"]):
            engine.approvals.submit_owner_approval(OwnerApprovalSubmission(
                approval_request_digest=row["approval_request_digest"], kind="CLIENT_REBIND",
                outcome="APPROVED", signed_record_type="client.rebind",
                signed_record=proof["payload"], signature=proof["att"][0],
            ), idempotency_key="recover-" + row["bundle_id"])
            approval = engine.store.get_approval(row["approval_request_digest"])
    if not approval or approval["status"] == "PENDING":
        return
    if approval["status"] != "APPROVED":
        row.update(status="REJECTED", reason_codes=[ReasonCode.WRITER_FENCED.value])
        engine.store.save_bundle(row)
        return
    signed = approval["signed_record"]
    status = engine.status.get_account_status(engine.account_id, respect_pause=False)
    _require(status.active_writer_fence == signed["writer_fence"]
             and signed["new_delegate_key_id"] in status.keyset["delegate_key_ids"],
             "writer has not changed on the ledger")
    snapshot = loads_strict((engine.store.get_meta("snapshot:" + row["bundle_id"]) or "").encode())
    watermark = int(snapshot["summary"]["watermark"])
    chain = [engine.ledger.get_checkpoint(str(i)).model_dump(mode="json", by_alias=True)
             for i in range(watermark + 1)]
    history: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = engine.ledger.get_ledger_journal(after_seq=cursor, limit=200)
        history.extend(e.transaction for e in page.entries
                       if e.checkpoint_seq is not None and int(e.checkpoint_seq) <= watermark)
        if not page.has_more:
            break
        _require(page.next_after_seq and page.next_after_seq != cursor, "incomplete journal")
        cursor = page.next_after_seq
    bundle = build_bundle(**snapshot, chain=chain, history=history,
                          rebind={"body": signed, "signature": approval["signature"]})
    row.update(status="READY", bundle_b64=base64.b64encode(dumps(bundle)).decode("ascii"))
    engine.store.save_bundle(row)


def _restore(engine: AgentNodeEngine, bundle: dict[str, Any], checked: dict[str, Any]) -> str:
    chain, summary, terms_list, mandate, rebind, _, envelope = bundle["items"]
    owner = rebind["body"]["account_id"]
    rt = engine.genesis.runtimes[engine.config.runtime_id]
    _require(rt.is_standby and engine._standby and rt.delegate_key_id == rebind["body"]["new_delegate_key_id"],
             "wrong destination or a writer already exists")
    status = engine.status.get_account_status(owner, respect_pause=False)
    _require(status.active_writer_fence == checked["writer_fence"]
             and status.policy_state["policy_epoch"] == rebind["body"]["policy_epoch"]
             and rt.delegate_key_id in status.keyset["delegate_key_ids"],
             "ownership change is not final")
    _require(engine.ledger.get_checkpoint(summary["watermark"]).body_digest == chain[-1]["body_digest"],
             "export is not on the active chain")
    terms, = terms_list
    hold, = summary["holds"]
    current = engine.ledger.get_ledger_hold(hold["hold_id"])
    _require(current.term_cid == summary["term_cids"][0] and current.principal_amount == hold["amount"]
             and [s.model_dump() for s in current.frozen_slices] == summary["frozen_slices"],
             "active dispute changed since export")
    op_id = envelope["att"][0]["ctx"]["operation_id"]
    lookup = engine.ledger.get_ledger_operation(op_id, account_id=owner)
    _require(lookup.status == "FINAL" and lookup.original_operation_id == op_id, "original hold unavailable")
    payee = engine.gate_runner._resolve_bond_payee(terms)
    _require(payee, "missing payee")
    budget = summary["budget_state"]
    key = BudgetKey(owner, budget["budget_authority_id"], budget["asset_id"])
    _require(budget.get("held_amount") == current.locked_amount, "budget and locked amount differ")
    epoch = engine.status.current_ledger_epoch(allow_cached=True)
    cid = current.term_cid
    pinned = pin({k: v for k, v in terms.items() if k != "app_terms"}, terms["app_terms"])
    previews, total, carry = compute_terms_previews(terms, opened_epoch=int(current.ref_epoch))
    _require(pinned.term_cid == cid and total == int(current.locked_amount), "inconsistent terms")
    # Both verification paths have completed. The cold rebind pins this
    # account to the receiving signer, never exporting a secret key.
    engine.approvals._apply_verified_policy_update(
        "client.rebind", rebind["body"], rebind["signature"], status, epoch,
    )
    store = engine.store
    store.set_meta("imported_account", owner)
    store.set_meta("writer_fence", checked["writer_fence"])
    store.set_meta("transferred_authority", budget["budget_authority_id"])
    reservation_id = f"res:pay_hold:{key.budget_authority_id}:{cid}"
    reservation = BudgetReservation(reservation_id, key, op_id, total, term_cid=cid)
    store.save_budget_ledger(BudgetLedger(
        spent=((key, int(budget["spent_amount"])),),
        reservations=((reservation_id, reservation),),
    ))
    store.save_pinned_terms(term_cid=cid, terms=terms, protocol_view=pinned.protocol_view,
                            all_in_total=str(total), carry_total=str(carry), hold_previews=previews,
                            signed=True, source_account_id=payee, epoch=epoch)
    # Preserve the first dispatch and expose it for a read-only status
    # lookup. Never re-submit a transferred operation, even on timeout.
    store.save_operation({
        "operation_id": op_id, "original_operation_id": op_id, "proposal_id": "import-" + op_id[:64],
        "action_kind": "PAY_HOLD", "stage": "UNKNOWN", "decision": "INDETERMINATE",
        "sub_state": "PENDING", "reason_codes": ["EFFECT_UNKNOWN"], "term_cid": cid,
        "budget_reservation": {
            "reservation_id": reservation_id, "budget_authority_id": key.budget_authority_id,
            "asset_id": key.asset_id, "amount": str(total), "fee_amount": "0", "term_cid": cid,
        },
        "exposure": [{"asset_id": key.asset_id, "exponent": current.exponent, "amount": str(total)}],
        "signer_invoked": False, "reconciled": False, "dispatched_envelope": envelope,
        "target_kind": "ledger", "target_endpoint": payee, "recorded_epoch": epoch,
    })
    store.set_meta("transferred_operation", op_id)
    store.upsert_known_hold({
        "hold_id": current.hold_id, "term_cid": cid, "payer_account_id": owner, "payee_account_id": payee,
        "asset_id": current.asset_id, "exponent": current.exponent, "principal_amount": current.principal_amount,
        "carry_amount": current.carry_amount, "locked_amount": current.locked_amount,
        "max_hold_epochs": current.max_hold_epochs, "release_rule_digest": terms["holds"][0]["release_rule_digest"],
        "opened_epoch": int(current.ref_epoch), "state": current.state, "operation_id": op_id,
        "last_event_state": current.state,
    })
    return owner


def receive(engine: AgentNodeEngine, request: BundleImportRequest) -> BundleResponse:
    from wwaa_services.agent_node.runtime.bundle_checks import request_verifier_report, verify_bundle

    _require(len(request.bundle_b64) <= 24 * 1024 * 1024, "oversized bundle")
    try:
        raw = base64.b64decode(request.bundle_b64, validate=True)
        bundle = loads_strict(raw, reject_noncanonical=True, max_bytes=16 * 1024 * 1024)
        primary = verify_bundle(bundle, engine.genesis)
        if request.expected_manifest_digest and primary["manifest_digest"] != request.expected_manifest_digest:
            raise ValueError("unexpected manifest")
        second = request_verifier_report(bundle, SOCKET)
        if dumps(primary) != dumps(second):
            raise ValueError("divergent reports")
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError) as exc:
        raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, "import verification failed") from exc

    bid = "import-" + primary["manifest_digest"][5:61]
    with engine.store.write_tx():
        _restore(engine, bundle, primary)
        engine.store.save_bundle({
            "bundle_id": bid, "direction": "IMPORT", "status": "IMPORTED", "import_report": primary,
            "verify2_report": second, "recorded_epoch": engine.status.current_ledger_epoch(allow_cached=True),
        })
    return BundleResponse(bundle_id=bid, direction="IMPORT", status="IMPORTED",
                          import_report=public_report(primary, second))


def public_report(primary: dict[str, Any] | None, second: dict[str, Any] | None) -> BundleImportReport | None:
    if not primary:
        return None
    return BundleImportReport(
        manifest_digest=primary["manifest_digest"], writer_fence=primary["writer_fence"],
        items_verified=primary["items_verified"], verify2_equal=bool(second) and primary == second,
    )

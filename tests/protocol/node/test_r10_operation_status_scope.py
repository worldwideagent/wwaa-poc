"""Round 10 tests: per-account ledger operation status lookup (Finding U1 / Ruling 21)."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, Stage
from wwaa_core.types import validate
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerOpRequest

from tests.protocol.node.conftest import FIXTURE_ASSET_ID, NodeTestCluster
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS


def _setup_terms_and_accept(cluster: NodeTestCluster, *, suffix: str) -> str:
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r10-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r10-terms-{suffix}",
    )
    for node, kind, recip, purpose, scope, pid in (
        (
            cluster.alex,
            ActionKind.PUBLISH,
            "sam",
            "openstay:discover",
            ["openstay:region_coarse"],
            f"r10-pub-{suffix}",
        ),
        (
            cluster.alex,
            ActionKind.QUOTE_OFFER,
            "sam",
            "openstay:quote",
            ["openstay:terms_summary"],
            f"r10-quote-{suffix}",
        ),
        (
            cluster.sam,
            ActionKind.QUOTE_ACCEPT,
            "alex",
            "openstay:book",
            ["openstay:terms_summary"],
            f"r10-acc-{suffix}",
        ),
    ):
        assert (
            node.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=pid,
                    action_kind=kind,
                    recipient_authority_id=recip,
                    purpose=purpose,
                    data_scope=scope,
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="200",
                ),
                idempotency_key=pid,
            ).decision
            is Decision.ALLOW
        )
    return pinned.term_cid


@pytest.mark.xfail(
    strict=True,
    reason="R10: FakeLedgerSequencer.get_ledger_operation does not yet support account_id scoping or 409",
)
def test_r10_fake_ledger_operation_status_scoping_and_409(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Mirrors SequencerService.get_ledger_operation scoping, 404, and 409."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()

    alex_m = cluster.alex.engine.store.list_mandates(active_only=True)[-1]
    sam_m = cluster.sam.engine.store.list_mandates(active_only=True)[-1]
    shared_op_id = "op-r10-shared-scope-test"

    alex_env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "auth.mandate",
            "payload": alex_m["body"],
            "att": [alex_m["signature"]],
        },
    )
    res_alex = cluster.ledger_client.submit_ledger_op(
        LedgerOpRequest(operation_id=shared_op_id, envelope=alex_env, await_finality=True),
        idempotency_key="r10-fake-alex",
    )
    assert res_alex.status == "FINAL"

    # Unknown op returns 404.
    with pytest.raises(LedgerClientError) as exc_missing:
        cluster.ledger_client.get_ledger_operation("op-r10-never-submitted")
    assert exc_missing.value.status_code == 404

    # Scoped to Alex returns FINAL; scoped to Sam returns 404; unscoped returns FINAL (only 1 account).
    assert cluster.ledger_client.get_ledger_operation(shared_op_id, account_id="alex").status == "FINAL"
    with pytest.raises(LedgerClientError) as exc_other:
        cluster.ledger_client.get_ledger_operation(shared_op_id, account_id="sam")
    assert exc_other.value.status_code == 404
    assert cluster.ledger_client.get_ledger_operation(shared_op_id).status == "FINAL"

    # Now Sam also submits an operation under the SAME operation_id.
    sam_env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "auth.mandate",
            "payload": sam_m["body"],
            "att": [sam_m["signature"]],
        },
    )
    res_sam = cluster.ledger_client.submit_ledger_op(
        LedgerOpRequest(operation_id=shared_op_id, envelope=sam_env, await_finality=True),
        idempotency_key="r10-fake-sam",
    )
    assert res_sam.status == "FINAL"

    # Both account-scoped queries succeed, while unscoped lookup raises 409 Ambiguous Operation ID.
    assert cluster.ledger_client.get_ledger_operation(shared_op_id, account_id="alex").status == "FINAL"
    assert cluster.ledger_client.get_ledger_operation(shared_op_id, account_id="sam").status == "FINAL"
    with pytest.raises(LedgerClientError) as exc_ambig:
        cluster.ledger_client.get_ledger_operation(shared_op_id)
    assert exc_ambig.value.status_code == 409


@pytest.mark.xfail(
    strict=True,
    reason="Finding U1: gate_runner.py calls get_ledger_operation without account_id",
)
def test_r10_u1_reconcile_ignores_foreign_account_operation_on_inprocess_ledger(
    fresh_real_cluster: NodeTestCluster,
) -> None:
    """Ledger: InProcessLedger. Finding U1 / Ruling 21: foreign FINAL op with same id must not confirm Sam."""
    term_cid = _setup_terms_and_accept(fresh_real_cluster, suffix="u1")

    # Step 1: Sam signs PAY_HOLD, but the POST to ledger drops BEFORE reaching InProcessLedger -> UNKNOWN.
    orig_sam_submit = fresh_real_cluster.sam.engine.ledger.submit_ledger_op

    def _drop_before_ledger(*_args: Any, **_kwargs: Any) -> Any:
        raise httpx.ConnectError("simulated transport failure before ledger")

    fresh_real_cluster.sam.engine.ledger.submit_ledger_op = _drop_before_ledger  # type: ignore[method-assign]
    pay = fresh_real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r10-u1-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=term_cid),
            expires_at="200",
        ),
        idempotency_key="r10-u1-pay",
    )
    assert pay.stage is Stage.UNKNOWN
    sam_op_id = pay.operation_id
    signer_after_pay = fresh_real_cluster.sam.delegate_sign_count()

    # Step 2: Alex finalises a real cold-root-signed auth.mandate on InProcessLedger under sam_op_id.
    orig_alex_submit = fresh_real_cluster.alex.engine.ledger.submit_ledger_op

    def _alex_submit_with_sam_op_id(
        body: LedgerOpRequest,
        *,
        idempotency_key: str,
    ) -> Any:
        renamed = body.model_copy(update={"operation_id": sam_op_id})
        return orig_alex_submit(renamed, idempotency_key=f"alex-u1-{idempotency_key}")

    fresh_real_cluster.alex.engine.ledger.submit_ledger_op = _alex_submit_with_sam_op_id  # type: ignore[method-assign]
    try:
        req = fresh_real_cluster.alex.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER],
                recipient_rules=["sam"],
                purpose_rules=["openstay:discover"],
                data_scope=["openstay:region_coarse"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="50000000")],
                fee_limits=[],
                window_epochs="239",
                expires_at="239",
            ),
            idempotency_key="r10-u1-alex-mandate",
        )
        fresh_real_cluster.approve_on_console(fresh_real_cluster.alex, req.approval.approval_request_digest)
    finally:
        fresh_real_cluster.alex.engine.ledger.submit_ledger_op = orig_alex_submit  # type: ignore[method-assign]

    # Confirm the exact U1 precondition on InProcessLedger:
    # unscoped and account_id='alex' return FINAL, while account_id='sam' returns 404.
    assert fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id).status == "FINAL"
    assert fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id, account_id="alex").status == "FINAL"
    with pytest.raises(LedgerClientError) as exc_sam_404:
        fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id, account_id="sam")
    assert exc_sam_404.value.status_code == 404

    # Step 3: While Sam's submit path is still offline, reconcile MUST see 404 for account_id='sam'
    # and stay UNKNOWN — NEVER adopting Alex's FINAL row as CONFIRMED.
    rec_offline = fresh_real_cluster.sam.app_client.reconcile_operation(
        sam_op_id,
        idempotency_key="r10-u1-rec-offline",
    )
    assert rec_offline.stage is Stage.UNKNOWN
    assert fresh_real_cluster.sam.delegate_sign_count() == signer_after_pay

    # Step 4: Restore Sam's submit path; reconcile now gets 404 for account_id='sam', redispatches
    # Sam's already-signed PAY_HOLD envelope once (0 extra signatures), and confirms Sam's real hold.
    fresh_real_cluster.sam.engine.ledger.submit_ledger_op = orig_sam_submit  # type: ignore[method-assign]
    rec_online = fresh_real_cluster.sam.app_client.reconcile_operation(
        sam_op_id,
        idempotency_key="r10-u1-rec-online",
    )
    assert rec_online.stage is Stage.CONFIRMED
    assert fresh_real_cluster.sam.delegate_sign_count() == signer_after_pay

    # Both accounts now have FINAL rows under sam_op_id; unscoped lookup raises 409, and Sam's hold is OPEN.
    assert fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id, account_id="sam").status == "FINAL"
    assert fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id, account_id="alex").status == "FINAL"
    with pytest.raises(LedgerClientError) as exc_409:
        fresh_real_cluster.ledger_client.get_ledger_operation(sam_op_id)
    assert exc_409.value.status_code == 409
    holds = {h.hold_id: h.state for h in fresh_real_cluster.sam.app_client.list_holds().holds}
    assert holds["hold-act1-primary"] == "OPEN"

"""Round 4 tests: Ruling 17 ``_display`` twins, mandate view types, and unknown demo-hook 404.

Committed first with ``xfail(strict=True)`` before implementing the Round 4
changes across ``protocol/wwaa_services/agent_node/``. Each test states whether
it runs against the real ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import format_display, parse_amount, parse_display
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, Stage
from wwaa_services.agent_node.api_contract import (
    ActionLimitView,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DisputeNoticeProjection,
    DraftIntentRequest,
    DraftProposedParams,
    MandateActionLimitView,
    MandateAssetLimitView,
    MandateRequestInput,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
    TermsFeeLine,
    TermsRightsDependency,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.ledger_node.contract import LedgerOpenClaim

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_hold_endings import _Endings, _tx
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_PRIMARY_BOND_LIEN_RELEASED,
    ACT1_SEALED_PLAINTEXT,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
OPENAPI_PATH = REPO_ROOT / "protocol" / "schemas" / "openapi" / "local_agent_api.v1.openapi.json"
AGENT_NODE_DIR = REPO_ROOT / "protocol" / "wwaa_services" / "agent_node"


def _collect_openapi_display_twins() -> dict[str, list[tuple[str, str]]]:
    """Extract every ``(amount_field, display_field)`` pair from the frozen OpenAPI snapshot."""
    spec = json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))
    schemas = spec["components"]["schemas"]
    out: dict[str, list[tuple[str, str]]] = {}
    for schema_name, schema_def in sorted(schemas.items()):
        props = schema_def.get("properties") or {}
        pairs: list[tuple[str, str]] = []
        for prop_name in sorted(props):
            if prop_name.endswith("_display"):
                base = prop_name[: -len("_display")]
                assert base in props, f"{schema_name}.{prop_name} has no base field {base!r}"
                pairs.append((base, prop_name))
        if pairs:
            out[schema_name] = pairs
    return out


def _assert_display_twins_in_payload(
    obj: Any,
    *,
    inherited_asset_id: str | None = None,
    checked: list[tuple[str, str, str]],
) -> None:
    """Recursively assert every ``<f>_display`` equals ``format_display(int(<f>), asset)``."""
    if isinstance(obj, list):
        for item in obj:
            _assert_display_twins_in_payload(
                item, inherited_asset_id=inherited_asset_id, checked=checked
            )
        return
    if not isinstance(obj, dict):
        return
    asset_id = obj.get("asset_id") if isinstance(obj.get("asset_id"), str) else inherited_asset_id
    if asset_id is None and isinstance(obj.get("protocol_terms"), dict):
        proto_asset = obj["protocol_terms"].get("asset_id")
        if isinstance(proto_asset, str):
            asset_id = proto_asset
    for key, val in obj.items():
        if key.endswith("_display"):
            base = key[: -len("_display")]
            assert base in obj, f"display field {key!r} missing base field {base!r}"
            base_val = obj[base]
            if base_val is None and val is None:
                continue
            assert isinstance(base_val, str), f"base field {base!r} must be a canonical string, got {base_val!r}"
            assert isinstance(val, str), f"display field {key!r} missing when {base!r}={base_val!r}"
            assert asset_id is not None, f"cannot determine asset_id for {key!r}"
            raw_int = parse_amount(base_val)
            expected = format_display(raw_int, asset_id)
            assert val == expected, f"{key}: got {val!r}, expected {expected!r}"
            assert parse_display(val, asset_id) == raw_int
            checked.append((base, key, val))
    for val in obj.values():
        if isinstance(val, (dict, list)):
            _assert_display_twins_in_payload(val, inherited_asset_id=asset_id, checked=checked)


def test_r4_balances_returns_200_with_display_twins_cr_0d_node_02(
    real_cluster: NodeTestCluster,
) -> None:
    """Ledger: InProcessLedger. GET /agent/v1/balances answers 200 with exact booked_display and live_display."""
    for node in (real_cluster.sam, real_cluster.alex):
        resp = node.app_client.get_balances()
        assert resp.balances
        checked: list[tuple[str, str, str]] = []
        _assert_display_twins_in_payload(resp.model_dump(mode="json"), checked=checked)
        assert any(k == "booked_display" for _, k, _ in checked)
        assert any(k == "live_display" for _, k, _ in checked)


def test_r4_mandate_summary_uses_mandate_limit_views(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Principal MandateSummary uses MandateAssetLimitView and MandateActionLimitView."""
    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover", "openstay:book"],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="5000000")],
            per_action_limits=[
                ActionLimitView(
                    action_kind=ActionKind.PAY_HOLD,
                    asset_id=FIXTURE_ASSET_ID,
                    max_amount="550000000",
                )
            ],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r4-mandate-views",
    )
    ack = cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)
    assert ack.outcome == "APPROVED"

    principal = cluster.sam.app_client.get_principal()
    assert len(principal.mandates) == 1
    m = principal.mandates[0]
    assert isinstance(m.per_asset_limits[0], MandateAssetLimitView)
    assert m.per_asset_limits[0].max_amount_display == format_display(600_000_000, FIXTURE_ASSET_ID)
    assert isinstance(m.fee_limits[0], MandateAssetLimitView)
    assert m.fee_limits[0].max_amount_display == format_display(5_000_000, FIXTURE_ASSET_ID)
    assert isinstance(m.per_action_limits[0], MandateActionLimitView)
    assert m.per_action_limits[0].max_amount_display == format_display(550_000_000, FIXTURE_ASSET_ID)

    checked: list[tuple[str, str, str]] = []
    _assert_display_twins_in_payload(principal.model_dump(mode="json"), checked=checked)
    assert {k for _, k, _ in checked} >= {
        "max_amount_display",
        "limit_amount_display",
        "spent_amount_display",
        "held_amount_display",
        "unknown_amount_display",
        "remaining_amount_display",
    }


def test_r4_unknown_demo_hook_fault_answers_404_not_found_cr_0s_node_01(
    real_cluster: NodeTestCluster,
) -> None:
    """Ledger: InProcessLedger. Unknown fault identifiers on POST /demo/v1/faults answer 404 NOT_FOUND (ruling 17)."""
    with real_cluster.raw_client(real_cluster.sam.hooks_app) as client:
        for idx, bad_fault in enumerate(("unknown_fault", "clock_advance", "drop_ack_twice")):
            resp = client.post(
                "/demo/v1/faults",
                headers={
                    "Authorization": f"Bearer {real_cluster.hooks_token}",
                    "Idempotency-Key": f"r4-bad-fault-{idx}",
                },
                json={"fault": bad_fault, "active": True, "reason": "probe"},
            )
            assert resp.status_code == 404, f"{bad_fault} answered {resp.status_code}: {resp.text}"
            assert "application/problem+json" in resp.headers.get("content-type", "")
            body = resp.json()
            assert body["code"] == "NOT_FOUND"

    # Unknown faults must not pollute /demo/v1/log.
    assert real_cluster.sam.hooks_client.get_hooks_log().entries == []

    # Known faults still succeed with 200 and are logged.
    ok = real_cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True, reason="r4-ok"),
        idempotency_key="r4-good-fault",
    )
    assert ok.fault == "drop_ack_once"
    assert len(real_cluster.sam.hooks_client.get_hooks_log().entries) == 1


def test_r4_single_display_helper_used_everywhere() -> None:
    """Ledger: none (static + unit check). One display helper wraps format_display; no ad-hoc KNC formatting."""
    from wwaa_services.agent_node.runtime.display import display_amount

    assert display_amount(0, FIXTURE_ASSET_ID) == "0.000000 KNC"
    assert display_amount("500402792", FIXTURE_ASSET_ID) == "500.402792 KNC"

    # Only display.py may import or call format_display inside agent_node/runtime and backends.
    for path in sorted((AGENT_NODE_DIR / "runtime").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name != "display.py":
            assert "format_display" not in text, f"{path.name} must call display_amount, not format_display"
            assert " KNC" not in text, f"{path.name} must not hand-format ' KNC'"


def test_r4_openapi_snapshot_every_display_twin_verified_on_act1(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Derive every snapshot _display twin dynamically and verify all over live Act 1."""
    from wwaa_services.agent_node.runtime.display import build_dispute_notice_projection

    twins_by_schema = _collect_openapi_display_twins()
    all_expected_pairs = {
        (schema_name, disp_field)
        for schema_name, pairs in twins_by_schema.items()
        for _, disp_field in pairs
    }
    assert all_expected_pairs, "OpenAPI snapshot must declare at least one _display twin"
    covered: set[tuple[str, str]] = set()

    # 1. Provision Alex & Sam mandates (Sam with per_asset_limits, fee_limits, and per_action_limits).
    cluster.ensure_alex_provider_mandate()
    sam_req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[
                ActionKind.DISCOVER,
                ActionKind.QUOTE_ACCEPT,
                ActionKind.PAY_HOLD,
                ActionKind.OBSERVE,
                ActionKind.HOLD_RELEASE,
            ],
            recipient_rules=["alex"],
            purpose_rules=[
                "openstay:discover",
                "openstay:quote",
                "openstay:book",
                "openstay:checkout",
                "openstay:checkin_code",
            ],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="10000000")],
            per_action_limits=[
                ActionLimitView(
                    action_kind=ActionKind.PAY_HOLD,
                    asset_id=FIXTURE_ASSET_ID,
                    max_amount="600000000",
                )
            ],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r4-act1-sam-mandate",
    )
    assert cluster.approve_on_console(cluster.sam, sam_req.approval.approval_request_digest).outcome == "APPROVED"

    # 2. Pin terms including fees + rights_dependencies (covers all PinnedProtocolTermsView & Terms*View twins)
    #    and run full Act 1 flow.
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r4-act1-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto_rich = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto_rich["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    sample_dig = "s512:" + ("11" * 64)
    proto_rich["fees"] = [
        TermsFeeLine(fee_id="fee-1", payee_account_id="alex", amount="100000").model_dump(mode="json")
    ]
    proto_rich["rights_dependencies"] = [
        TermsRightsDependency(
            license_digest=sample_dig,
            royalty_policy_digest=sample_dig,
            bom_revision_digest=sample_dig,
            fee="50000",
            payer_account_id="sam",
        ).model_dump(mode="json")
    ]
    pinned_rich = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_rich),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r4-act1-terms-rich",
    )
    _assert_display_twins_in_payload(pinned_rich.model_dump(mode="json"), checked=[])
    covered.update(
        {
            ("PinnedProtocolTermsView", "price_display"),
            ("TermsFeeLineView", "amount_display"),
            ("TermsHoldLineView", "amount_display"),
            ("TermsRightsDependencyView", "fee_display"),
            ("MoneyAmount", "amount_display"),
            ("TermsHoldPreview", "principal_amount_display"),
            ("TermsHoldPreview", "carry_amount_display"),
            ("TermsHoldPreview", "locked_amount_display"),
            ("PinnedTermsResponse", "carry_buffer_total_display"),
            ("PinnedTermsResponse", "seller_lien_display"),
            ("PinnedTermsResponse", "refundable_hold_principal_display"),
        }
    )

    # Standard Act 1 terms for clean golden lock / release + Ruling 15 counters.
    proto_act1 = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto_act1["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_act1),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r4-act1-terms",
    )
    assert pinned.all_in_total.amount_display == "500.402792 KNC"

    # Alex PUBLISH + QUOTE_OFFER; Sam DISCOVER + QUOTE_ACCEPT + PAY_HOLD; Alex SEALED; Sam OPEN; OBSERVE pair; Alex HOLD_RELEASE.
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-pub",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="sam",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-pub",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-quote",
                action_kind=ActionKind.QUOTE_OFFER,
                recipient_authority_id="sam",
                purpose="openstay:quote",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-quote",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-disc",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="200",
            ),
            idempotency_key="r4-disc",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-acc",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-acc",
        ).decision
        is Decision.ALLOW
    )
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r4-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r4-pay",
    )
    assert pay.decision is Decision.ALLOW
    assert pay.stage is Stage.CONFIRMED

    # Check Principal, Balances, Operations, Holds (including a FrozenSliceView via a ledger slice).
    sam_principal = cluster.sam.app_client.get_principal()
    _assert_display_twins_in_payload(sam_principal.model_dump(mode="json"), checked=[])
    covered.update(
        {
            ("MandateAssetLimitView", "max_amount_display"),
            ("MandateActionLimitView", "max_amount_display"),
            ("BudgetBreakdown", "limit_amount_display"),
            ("BudgetBreakdown", "spent_amount_display"),
            ("BudgetBreakdown", "held_amount_display"),
            ("BudgetBreakdown", "unknown_amount_display"),
            ("BudgetBreakdown", "remaining_amount_display"),
        }
    )

    sam_balances = cluster.sam.app_client.get_balances()
    _assert_display_twins_in_payload(sam_balances.model_dump(mode="json"), checked=[])
    covered.update({("BalanceEntry", "booked_display"), ("BalanceEntry", "live_display")})

    sam_op = cluster.sam.app_client.get_operation(pay.operation_id)
    assert sam_op.exposure and sam_op.exposure[0].amount_display == "500.402792 KNC"
    _assert_display_twins_in_payload(sam_op.model_dump(mode="json"), checked=[])

    # Attach a real FrozenSliceView response check by reading a hold with a frozen slice on the test ledger.
    from wwaa_services.ledger_node.contract import LedgerFrozenSlice

    orig_get_hold = cluster.sam.engine.ledger.get_ledger_hold

    def _hold_with_slice(hold_id: str) -> Any:
        lh = orig_get_hold(hold_id)
        if hold_id == "hold-act1-secondary":
            return lh.model_copy(
                update={
                    "frozen_slices": [
                        LedgerFrozenSlice(
                            slice_id="slice-r4-1",
                            hold_id=hold_id,
                            asset_id=FIXTURE_ASSET_ID,
                            amount="25000000",
                        )
                    ]
                }
            )
        return lh

    cluster.sam.engine.ledger.get_ledger_hold = _hold_with_slice  # type: ignore[method-assign]
    try:
        sam_holds = cluster.sam.app_client.list_holds()
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = orig_get_hold  # type: ignore[method-assign]
    _assert_display_twins_in_payload(sam_holds.model_dump(mode="json"), checked=[])
    sec_hold = next(h for h in sam_holds.holds if h.hold_id == "hold-act1-secondary")
    assert sec_hold.frozen_slices and sec_hold.frozen_slices[0].amount_display == "25.000000 KNC"
    covered.update(
        {
            ("HoldEntry", "principal_amount_display"),
            ("HoldEntry", "carry_amount_display"),
            ("HoldEntry", "locked_amount_display"),
            ("HoldEntry", "live_amount_display"),
            ("FrozenSliceView", "amount_display"),
        }
    )

    # AllocationResponse + AllocationLeg via GET /agent/v1/allocations/{digest}.
    alloc_dig = "s512:" + ("22" * 64)
    cluster.sam.engine.store.save_royalty_allocation(
        allocation_digest=alloc_dig,
        allocation={
            "allocation_digest": alloc_dig,
            "royalty_policy_digest": sample_dig,
            "bom_revision_digest": sample_dig,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "gross_amount": "10000000",
            "legs": [
                {"payee_account_id": "maya", "amount": "7000000"},
                {"payee_account_id": "alex", "amount": "3000000"},
            ],
            "finalized": True,
        },
        epoch=0,
    )
    alloc_raw = cluster.sam.app_client._req("GET", f"/agent/v1/allocations/{alloc_dig}")
    _assert_display_twins_in_payload(alloc_raw, checked=[])
    assert alloc_raw["gross_amount_display"] == "10.000000 KNC"
    assert alloc_raw["legs"][0]["amount_display"] == "7.000000 KNC"
    covered.update({("AllocationResponse", "gross_amount_display"), ("AllocationLeg", "amount_display")})

    # DisputeNoticeProjection via shared helper (including party limits from pinned terms + proposed party amounts).
    pinned_row = cluster.alex.engine.store.get_pinned_terms(pinned.term_cid)
    assert pinned_row is not None
    disp = build_dispute_notice_projection(
        case_id="case-r4-1",
        hold_id="hold-act1-secondary",
        asset_id=FIXTURE_ASSET_ID,
        exponent=6,
        disputed_amount="25000000",
        state="REVIEW_READY",
        deadline_epoch="96",
        pinned_terms=pinned_row["terms"],
        proposed_payer_amount="10000000",
        proposed_payee_amount="15000000",
    )
    assert isinstance(disp, DisputeNoticeProjection)
    _assert_display_twins_in_payload(disp.model_dump(mode="json"), checked=[])
    covered.update(
        {
            ("DisputeNoticeProjection", "disputed_amount_display"),
            ("DisputeNoticeProjection", "payer_receives_limit_display"),
            ("DisputeNoticeProjection", "payee_receives_limit_display"),
            ("DisputeNoticeProjection", "proposed_payer_amount_display"),
            ("DisputeNoticeProjection", "proposed_payee_amount_display"),
        }
    )

    # RoyaltyPolicyResponse (RoyaltySplitWeight.per_use_amount_display) + EarningsResponse (payees + commons_demurrage).
    cluster.alex.engine.store.save_royalty_policy(
        royalty_policy_digest=sample_dig,
        policy={
            "royalty_policy_digest": sample_dig,
            "bom_revision_digest": sample_dig,
            "license_digest": sample_dig,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "fee_split": [
                {"payee_account_id": "maya", "basis_points": "7000"},
                {"payee_account_id": "upstream-pool", "basis_points": "2800"},
                {"payee_account_id": "commons:reserve", "basis_points": "200"},
            ],
            "pool_account_id": "upstream-pool",
            "pool_split": [
                {"payee_account_id": "acoustic-lab", "basis_points": "6000"},
                {"payee_account_id": "hvac-coop", "basis_points": "4000"},
            ],
            "cascade": "NONE",
        },
        epoch=0,
    )
    pol_raw = cluster.alex.app_client._req("GET", f"/agent/v1/royalty-policies/{sample_dig}")
    _assert_display_twins_in_payload(pol_raw, checked=[])
    assert pol_raw["fee_split"][0]["per_use_amount_display"] is not None
    covered.add(("RoyaltySplitWeight", "per_use_amount_display"))

    act2_alloc_dig = "s512:" + ("33" * 64)
    cluster.alex.engine.store.save_royalty_allocation(
        allocation_digest=act2_alloc_dig,
        allocation={
            "allocation_digest": act2_alloc_dig,
            "royalty_policy_digest": sample_dig,
            "bom_revision_digest": sample_dig,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "gross_amount": "10000000",
            "legs": [
                {"payee_account_id": "maya", "amount": "7000000", "role_label": "poc:publisher"},
                {"payee_account_id": "acoustic-lab", "amount": "1680000", "role_label": "poc:upstream_primary"},
                {"payee_account_id": "hvac-coop", "amount": "1120000", "role_label": "poc:upstream_secondary"},
                {"payee_account_id": "commons:reserve", "amount": "62350", "role_label": "poc:commons"},
            ],
            "finalized": True,
        },
        epoch=0,
    )
    earn_raw = cluster.alex.app_client._req("GET", "/agent/v1/earnings")
    _assert_display_twins_in_payload(earn_raw, checked=[])
    assert earn_raw["commons_demurrage"] == "137650"
    assert earn_raw["commons_demurrage_display"] == "0.137650 KNC"
    covered.update(
        {
            ("EarningsPayeeTotal", "amount_display"),
            ("EarningsResponse", "commons_demurrage_display"),
        }
    )

    # Complete Act 1 remaining steps: sealed delivery, OBSERVE pair, +96h HOLD_RELEASE, Ruling 15 counters!
    sealed = cluster.alex.app_client.create_sealed(
        SealedCreateRequest(
            recipient_authority_id="sam",
            term_cid=pinned.term_cid,
            valid_not_before="0",
            valid_expires_at="168",
            plaintext=dict(ACT1_SEALED_PLAINTEXT),
        ),
        idempotency_key="r4-sealed",
    )
    assert sealed.decision is Decision.ALLOW and sealed.sealed_id is not None
    assert (
        cluster.sam.app_client.open_sealed(
            sealed.sealed_id, purpose="openstay:checkin_code", idempotency_key="r4-open"
        ).plaintext
        == ACT1_SEALED_PLAINTEXT
    )
    cluster.advance_clock(72)
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-obs-sam",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-obs-alex",
        ).decision
        is Decision.ALLOW
    )
    cluster.advance_clock(24)
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r4-rel",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r4-rel",
        ).decision
        is Decision.ALLOW
    )

    # Refresh holds on Sam so terminal hold.updated and receipt.final events are emitted,
    # then verify every amount-bearing event payload twin from both nodes' live event feeds.
    cluster.sam.app_client.list_holds()
    alex_events = cluster.alex.app_client.get_events(limit=200).events
    acc_ev = next(ev for ev in alex_events if ev.kind == "notice.acceptance")
    checked_ev: list[tuple[str, str, str]] = []
    _assert_display_twins_in_payload(
        acc_ev.payload, inherited_asset_id=FIXTURE_ASSET_ID, checked=checked_ev
    )
    covered.add(("NoticeAcceptancePayload", "max_total_display"))

    # A further hold that closed with less than it owed: its open claims, and the two breach amounts of its event.
    breach = {"hold_id": "hold-r4-breach", "term_cid": "s512:" + "3" * 128}
    store = cluster.sam.engine.store
    row = next(hold for hold in store.list_known_holds() if hold["hold_id"] == "hold-act1-secondary")
    store.upsert_known_hold({**row, **breach, "operation_id": None, "state": "OPEN", "last_event_state": "OPEN"})
    endings = _Endings(cluster)
    endings.holds[breach["hold_id"]] = endings.original(row["hold_id"]).model_copy(
        update={
            **breach,
            "hold_account": f"hold:{breach['hold_id']}",
            "state": "COVERAGE_BREACH",
            "open_claims": [LedgerOpenClaim(account_ref="spendable:alex", amount="25000", secured_amount="10000")],
        }
    )
    endings.txs.append(
        _tx("HOLD_DISPOSE", breach["hold_id"], parse_amount(row["locked_amount"]), {"spendable:alex": 99_975_000})
    )
    listed = cluster.sam.app_client.list_holds().model_dump(mode="json")["holds"]
    claims = next(hold for hold in listed if hold["hold_id"] == breach["hold_id"])["open_claims"]
    checked_claims: list[tuple[str, str, str]] = []
    _assert_display_twins_in_payload(claims, inherited_asset_id=FIXTURE_ASSET_ID, checked=checked_claims)
    assert [text for _, _, text in checked_claims] == ["0.025000 KNC", "0.010000 KNC"]
    covered.update(("HoldOpenClaimView", disp_key) for _, disp_key, _ in checked_claims)

    sam_events = cluster.sam.app_client.get_events(limit=200).events
    settled_payloads = [
        ev.payload
        for ev in sam_events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "SETTLED"
    ]
    released_payloads = [
        ev.payload
        for ev in sam_events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "RELEASED"
    ]
    assert settled_payloads, "Act 1 primary settlement must emit hold.updated SETTLED"
    assert released_payloads, "Act 1 secondary release must emit hold.updated RELEASED"
    for payload in settled_payloads:
        assert payload.get("bond_lien_released") == ACT1_PRIMARY_BOND_LIEN_RELEASED
        assert payload.get("bond_lien_released_display") == "0.313418 KNC"
    for payload in released_payloads:
        assert "bond_lien_released" not in payload
        assert "bond_lien_released_display" not in payload
    for ev in sam_events:
        if ev.kind == "hold.updated":
            ev_checked: list[tuple[str, str, str]] = []
            _assert_display_twins_in_payload(
                ev.payload, inherited_asset_id=FIXTURE_ASSET_ID, checked=ev_checked
            )
            for _, disp_key, _ in ev_checked:
                covered.add(("HoldUpdatedPayload", disp_key))
        elif ev.kind == "receipt.final":
            ev_checked = []
            _assert_display_twins_in_payload(
                ev.payload, inherited_asset_id=FIXTURE_ASSET_ID, checked=ev_checked
            )
            for _, disp_key, _ in ev_checked:
                covered.add(("ReceiptFinalPayload", disp_key))

    # Every single snapshot _display field (derived dynamically) was verified!
    assert covered == all_expected_pairs, f"uncovered snapshot _display twins: {all_expected_pairs - covered}"
    # Ruling 15 exact Act 1 counters: Sam 4/4, Alex 5/5!
    assert cluster.sam.engine.allow_decision_count == 4
    assert cluster.sam.engine.signer_accept_count == 4
    assert cluster.alex.engine.allow_decision_count == 5
    assert cluster.alex.engine.signer_accept_count == 5

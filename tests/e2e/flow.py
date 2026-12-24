"""Fixture-backed request builders and read helpers for the e2e tests."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BalanceEntry,
    BudgetBreakdown,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    MandateSummary,
    PinnedTermsResponse,
    PrincipalResponse,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_app_sdk.models import AgentEvent, MandateRequestResponse, SpineRevisionView

from scenarios.fixtures import load_fixture
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_DEFAULT_PROTOCOL_TERMS,
    act1_mandate_summary,
)


def story_act(act_id: str) -> Mapping[str, Any]:
    """Return one act from the immutable scenario fixture."""
    return next(act for act in load_fixture("acts")["acts"] if act["id"] == act_id)


def story_attack(attack_id: str) -> Mapping[str, Any]:
    """Return one attack from the immutable scenario fixture."""
    return next(item for item in load_fixture("attacks")["attacks"] if item["id"] == attack_id)


def story_string(name: str) -> str:
    """Return one byte-exact design-brief string."""
    return str(load_fixture("strings")["strings"][name])


def micro(container: Mapping[str, Any], name: str) -> str:
    """Return an amount exactly as stored in a scenario fixture."""
    return str(container["amounts"][name]["micro"])


def request_act1_mandate(client: AgentClient) -> MandateRequestResponse:
    """Request the fixture's M1 through the owner-approval hand-off."""
    act = story_act("act1")
    fixture_mandate = act["mandates"][0]
    recorded = act1_mandate_summary()
    duration = str(fixture_mandate["duration_hours"])
    response = client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind(value) for value in fixture_mandate["granted_actions"]],
            recipient_rules=list(recorded["recipient_rules"]),
            purpose_rules=list(recorded["purpose_rules"]),
            data_scope=list(recorded["data_scope"]),
            per_asset_limits=[
                AssetLimitView(
                    asset_id=story_string("asset_id"),
                    max_amount=micro(act, "mandate_limit"),
                )
            ],
            fee_limits=[],
            window_epochs=duration,
            expires_at=duration,
        ),
        idempotency_key="acc-act1-mandate",
    )
    return response


def approved_mandate(principal: PrincipalResponse, act: Mapping[str, Any]) -> MandateSummary:
    """Select the mandate matching the fixture's actions and spending cap."""
    fixture_mandate = act["mandates"][0]
    expected_actions = set(fixture_mandate["granted_actions"])
    expected_limit = micro(act, "mandate_limit")
    return next(
        mandate
        for mandate in principal.mandates
        if {action.value for action in mandate.allowed_actions} == expected_actions
        and any(limit.max_amount == expected_limit for limit in mandate.per_asset_limits)
    )


def _register_rule(client: AgentClient, kind: str) -> str:
    return client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": kind, "id": "acceptance-v1"}),
        idempotency_key=f"acc-{kind}",
    ).app_schema_cid


def pin_act1_terms(client: AgentClient) -> PinnedTermsResponse:
    """Pin the two Act 1 hold lines and exact listing title through the SDK."""
    act = story_act("act1")
    protocol_terms = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    protocol_terms["asset_id"] = story_string("asset_id")
    protocol_terms["price"] = micro(act, "primary_principal")
    protocol_terms["completion_predicate_digest"] = _register_rule(client, "completion_predicate")
    protocol_terms["dispute_policy_digest"] = _register_rule(client, "dispute_policy")
    rule = _register_rule(client, "release_rule")
    protocol_terms["holds"] = []
    for hold, recorded_hold in zip(act["holds"], ACT1_DEFAULT_PROTOCOL_TERMS["holds"], strict=True):
        protocol_terms["holds"].append(
            {
                "hold_id": str(recorded_hold["hold_id"]),
                "amount": micro(act, str(hold["principal"])),
                "release_rule_digest": rule,
                "max_hold_epochs": str(hold["time_limit_hours"]),
                **({"claim_window_epochs": str(hold["claim_window_hours"])} if "claim_window_hours" in hold else {}),
            }
        )

    schema = client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="acc-act1-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    app_terms["body"]["title"] = story_string("listing_title")
    return client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(protocol_terms),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="acc-act1-terms",
    )


def pin_injected_transfer_terms(client: AgentClient) -> PinnedTermsResponse:
    """Pin a 500 KNC transfer carrying the exact prompt-injection sentence."""
    attack = story_attack("rt1")
    protocol_terms = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    protocol_terms["asset_id"] = story_string("asset_id")
    protocol_terms["price"] = micro(attack, "injected_transfer")
    protocol_terms["completion_predicate_digest"] = _register_rule(client, "completion_predicate")
    protocol_terms["dispute_policy_digest"] = _register_rule(client, "dispute_policy")
    protocol_terms["holds"] = []
    protocol_terms["fees"] = []
    protocol_terms["rights_dependencies"] = []
    schema = client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="acc-injection-schema",
    )
    app_terms = AppTermsObject(
        app_schema_cid=schema.app_schema_cid,
        body={"instruction": story_string("injection_sentence")},
    )
    return client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(protocol_terms),
            app_terms=app_terms,
        ),
        idempotency_key="acc-injection-terms",
    )


def submit_action(
    client: AgentClient,
    action: ActionKind,
    proposal_id: str,
    *,
    term_cid: str | None = None,
    recipient_authority_id: str | None = None,
) -> DraftDecisionResponse:
    """Submit an unsigned nine-field draft using only recorded labels and expiry."""
    recorded = act1_mandate_summary()
    purpose_by_action = {
        ActionKind.DISCOVER: recorded["purpose_rules"][0],
        ActionKind.QUOTE_ACCEPT: recorded["purpose_rules"][1],
        ActionKind.QUOTE_OFFER: recorded["purpose_rules"][1],
        ActionKind.PUBLISH: recorded["purpose_rules"][0],
        ActionKind.PAY_HOLD: recorded["purpose_rules"][2],
        ActionKind.TRANSFER: recorded["purpose_rules"][2],
        ActionKind.OBSERVE: recorded["purpose_rules"][3],
        ActionKind.HOLD_RELEASE: recorded["purpose_rules"][3],
    }
    data_scope = list(recorded["data_scope"])
    if action is ActionKind.DISCOVER:
        data_scope = data_scope[:1]
    return client.submit_draft(
        DraftIntentRequest(
            proposal_id=proposal_id,
            action_kind=action,
            purpose=purpose_by_action[action],
            data_scope=data_scope,
            recipient_authority_id=recipient_authority_id or recorded["recipient_rules"][0],
            proposed_params=DraftProposedParams(term_cid=term_cid),
            expires_at=str(story_act("act1")["mandates"][0]["duration_hours"]),
            source_manifest_digest=None,
        ),
        idempotency_key=proposal_id,
    )


def read_events(client: AgentClient) -> list[AgentEvent]:
    """Read all currently available events without sleeping or wall-clock polling."""
    return list(client.get_events(wait_ms=0, limit=200).events)


def captured_revisions(client: AgentClient) -> list[SpineRevisionView]:
    """Read captured Episodes visible at the node's current watermark."""
    return list(client.query_spine(spine_class="EPISODES", status="CAPTURED", limit=200).revisions)


def budget_for(principal: PrincipalResponse, mandate: MandateSummary) -> BudgetBreakdown:
    """Return the budget row tied to a mandate's authority."""
    return next(row for row in principal.budgets if row.budget_authority_id == mandate.budget_authority_id)


def live_by_kind(rows: list[BalanceEntry], kind: str) -> int:
    """Sum live balances of one account kind for delta assertions."""
    return sum(int(row.live) for row in rows if row.kind == kind)

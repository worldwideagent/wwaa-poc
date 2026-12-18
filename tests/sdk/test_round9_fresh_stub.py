"""Round 9: fresh stub recording of an empty node, peers, and accept-before-pay.

The stub is a recording of shapes the real node already produces. It is not
the proof. NODE's tests/protocol/node/test_r11_* suite is the proof.
"""

from __future__ import annotations

import pytest
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    Decision,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    NotFoundError,
    ProtocolTermsInput,
    ReasonCode,
    SchemaInvalidError,
    Stage,
    TermsDraftRequest,
    TermsHoldLine,
)

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node


def _client(node, base_url: str) -> AgentClient:
    return AgentClient(base_url, node.token, transport=node.transport())


def _draft(
    action: ActionKind,
    proposal_id: str,
    *,
    purpose: str,
    recipient: str,
    term_cid: str | None = None,
) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose=purpose,
        data_scope=["action:unspecified"],
        recipient_authority_id=recipient,
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="168",
    )


def _hold(hold_id: str, amount: str, rule: str, *, action: str, slot: str | None, window: str | None) -> TermsHoldLine:
    return TermsHoldLine(
        hold_id=hold_id,
        amount=amount,
        release_rule_digest=rule,
        max_hold_epochs="168",
        default_action=action,
        claim_window_epochs=window,
        settle_slot=slot,
    )


@pytest.mark.unit
def test_fresh_principal_is_empty_and_peers_exclude_caller() -> None:
    """A fresh payer has no mandate, no budget, no terms, and no episodes."""
    node = build_act1_stub_node(start_mode="fresh")
    with _client(node, "http://sam-node:7100") as client:
        principal = client.get_principal()
        assert principal.account_id == "sam"
        assert principal.mandates == []
        assert principal.budgets == []
        with pytest.raises(NotFoundError):
            client.get_terms(act1.ACT1_TERM_CID)
        assert client.query_spine(spine_class="EPISODES").revisions == []

        listed = client.list_peers()
        assert listed.account_id == "sam"
        assert {peer.account_id for peer in listed.peers} == {"alex", "maya"}
        assert {peer.node_id for peer in listed.peers} == {"alex-node", "maya-node"}
        for peer in listed.peers:
            assert set(peer.model_dump().keys()) == {"account_id", "node_id"}


@pytest.mark.unit
def test_hold_line_settle_slot_round_trips_and_null_bond_binds() -> None:
    """The three close fields pass through, and a null bond_ref binds the recorded bond."""
    node = build_act1_provider_stub_node(start_mode="fresh")
    with _client(node, "http://alex-node:7100") as client:
        listed = client.list_peers()
        assert listed.account_id == "alex"
        assert {peer.account_id for peer in listed.peers} == {"sam", "maya"}

        schema = client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "Offer"}),
            idempotency_key="fresh-schema",
        )
        draft = TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=act1.FIXTURE_ASSET_ID,
                exponent=act1.FIXTURE_ASSET_EXPONENT,
                price=act1.ACT1_PRIMARY_PRINCIPAL,
                holds=[
                    _hold(
                        act1.ACT1_HOLD_PRIMARY_ID,
                        act1.ACT1_PRIMARY_PRINCIPAL,
                        act1.ACT1_RELEASE_RULE_PRIMARY,
                        action="settle",
                        slot="openstay:checkout_v1",
                        window=None,
                    ),
                    _hold(
                        act1.ACT1_HOLD_SECONDARY_ID,
                        act1.ACT1_SECONDARY_PRINCIPAL,
                        act1.ACT1_RELEASE_RULE_SECONDARY,
                        action="release",
                        slot=None,
                        window="24",
                    ),
                ],
                completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                observation_slots=["openstay:checkout_v1"],
                bond_ref=None,
            ),
            app_terms=AppTermsObject(
                app_schema_cid=schema.app_schema_cid,
                body={"title": "Canal flat", "region_coarse": "lakes"},
            ),
        )
        pinned = client.submit_terms_draft(draft, idempotency_key="fresh-terms")
        again = client.get_terms(pinned.term_cid)
        assert again.protocol_terms.bond_ref == act1.ACT1_BOND_REF
        primary, secondary = again.protocol_terms.holds
        assert primary.settle_slot == "openstay:checkout_v1"
        assert primary.default_action == "settle"
        assert primary.claim_window_epochs is None
        assert secondary.default_action == "release"
        assert secondary.claim_window_epochs == "24"
        assert secondary.settle_slot is None

        rejected = draft.model_copy(deep=True)
        rejected.protocol_terms.bond_ref = "s512:" + ("ab" * 64)
        with pytest.raises(SchemaInvalidError) as raised:
            client.submit_terms_draft(rejected, idempotency_key="fresh-terms-bad-bond")
        assert raised.value.status_code == 422


@pytest.mark.unit
def test_pay_hold_before_confirmed_quote_accept_is_denied() -> None:
    """PAY_HOLD is DENY TERMS_NOT_PINNED until a QUOTE_ACCEPT for that term is CONFIRMED."""
    node = build_act1_stub_node(start_mode="fresh")
    with _client(node, "http://sam-node:7100") as client:
        requested = client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER, ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD],
                recipient_rules=[peer.account_id for peer in client.list_peers().peers],
                purpose_rules=["action:discover"],
                data_scope=["action:unspecified"],
                per_asset_limits=[
                    AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount=act1.ACT1_MANDATE_LIMIT)
                ],
                window_epochs="168",
                expires_at="169",
                budget_authority_id=None,
            ),
            idempotency_key="fresh-mandate",
        )
        assert requested.approval.status == "PENDING"
        node.approve_mandate_request(requested.approval.approval_request_digest)
        principal = client.get_principal()
        assert len(principal.mandates) == 1
        assert principal.mandates[0].recipient_rules == ["alex", "maya"]
        assert principal.budgets[0].limit_amount == act1.ACT1_MANDATE_LIMIT
        assert principal.budgets[0].remaining_amount == act1.ACT1_MANDATE_LIMIT

        denied = client.submit_draft(
            _draft(
                ActionKind.PAY_HOLD,
                "prop-pay-early",
                purpose="action:pay_hold",
                recipient="alex",
                term_cid=act1.ACT1_TERM_CID,
            ),
            idempotency_key="pay-early",
        )
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == [ReasonCode.TERMS_NOT_PINNED]
        assert denied.signer_invoked is False


@pytest.mark.unit
def test_publish_to_payer_records_advert_and_quote_shapes() -> None:
    """A provider PUBLISH addressed to the payer records the real advert and quote."""
    payer = build_act1_stub_node(start_mode="fresh")
    provider = build_act1_provider_stub_node(start_mode="fresh")
    provider.link_peer(payer)
    with _client(provider, "http://alex-node:7100") as host, _client(payer, "http://sam-node:7100") as guest:
        schema = host.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "Offer"}),
            idempotency_key="adv-schema",
        )
        pinned = host.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=act1.FIXTURE_ASSET_ID,
                    exponent=act1.FIXTURE_ASSET_EXPONENT,
                    price=act1.ACT1_PRIMARY_PRINCIPAL,
                    holds=[
                        _hold(
                            act1.ACT1_HOLD_PRIMARY_ID,
                            act1.ACT1_PRIMARY_PRINCIPAL,
                            act1.ACT1_RELEASE_RULE_PRIMARY,
                            action="settle",
                            slot="openstay:checkout_v1",
                            window=None,
                        )
                    ],
                    completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                    dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                    observation_slots=["openstay:checkout_v1"],
                    bond_ref=None,
                ),
                app_terms=AppTermsObject(
                    app_schema_cid=schema.app_schema_cid,
                    body={"title": "Canal flat", "region_coarse": "lakes"},
                ),
            ),
            idempotency_key="adv-terms",
        )
        host_request = host.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.PUBLISH, ActionKind.QUOTE_OFFER],
                recipient_rules=["sam", "maya"],
                purpose_rules=["app:draft"],
                data_scope=["app:opaque_terms"],
                per_asset_limits=[
                    AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount="0")
                ],
                window_epochs="720",
                expires_at="720",
            ),
            idempotency_key="host-mandate",
        )
        provider.approve_mandate_request(host_request.approval.approval_request_digest)
        host.submit_draft(
            _draft(
                ActionKind.PUBLISH,
                "prop-pub",
                purpose="app:draft",
                recipient="sam",
                term_cid=pinned.term_cid,
            ),
            idempotency_key="adv-pub",
        )
        events = guest.get_events(wait_ms=0, limit=50).events
        captured = [event for event in events if event.payload.get("envelope_type") == "route.advert"]
        assert len(captured) == 1
        assert captured[0].term_cid == pinned.term_cid
        assert captured[0].verification.sender_authority_id == "alex"
        assert captured[0].payload["purpose"] == "app:draft"
        assert captured[0].payload["term_cid"] == pinned.term_cid

        revisions = guest.query_spine(spine_class="EPISODES").revisions
        offer = next(item for item in revisions if item.object_id == "advert-offer-alex")
        assert offer.payload["schema"] == "wwaa-poc/route.advert/1"
        body = offer.payload["app_synopsis"]["terms"]["app_terms"]["body"]
        assert body == {"title": "Canal flat", "region_coarse": "lakes"}
        assert "title" not in offer.payload
        preview = guest.get_terms(pinned.term_cid)
        assert preview.signed is False

        before = len(captured)
        guest.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER, ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD],
                recipient_rules=["alex"],
                purpose_rules=["action:discover"],
                data_scope=["action:unspecified"],
                per_asset_limits=[
                    AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount=act1.ACT1_MANDATE_LIMIT)
                ],
                window_epochs="168",
                expires_at="169",
            ),
            idempotency_key="guest-m1",
        )
        payer.approve_mandate_request()
        guest.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-discover", purpose="action:discover", recipient="alex"),
            idempotency_key="guest-discover",
        )
        after = [
            event
            for event in guest.get_events(wait_ms=0, limit=50).events
            if event.payload.get("envelope_type") == "route.advert"
        ]
        assert len(after) == before

        host.submit_draft(
            _draft(
                ActionKind.QUOTE_OFFER,
                "prop-quote",
                purpose="app:draft",
                recipient="sam",
                term_cid=pinned.term_cid,
            ),
            idempotency_key="adv-quote",
        )
        quoted = [
            event
            for event in guest.get_events(wait_ms=0, limit=50).events
            if event.payload.get("envelope_type") == "commerce.quote"
        ]
        assert len(quoted) == 1
        assert quoted[0].term_cid == pinned.term_cid
        assert quoted[0].payload["quote_digest"]
        quote_row = next(
            item
            for item in guest.query_spine(spine_class="EPISODES").revisions
            if item.payload.get("schema") == "wwaa-poc/commerce.quote/1"
        )
        assert quote_row.payload["term_cid"] == pinned.term_cid
        assert guest.get_terms(pinned.term_cid).signed is False

        accepted = guest.submit_draft(
            _draft(
                ActionKind.QUOTE_ACCEPT,
                "prop-accept",
                purpose="action:quote_accept",
                recipient="alex",
                term_cid=pinned.term_cid,
            ),
            idempotency_key="guest-accept",
        )
        assert accepted.decision is Decision.ALLOW
        assert accepted.stage is Stage.CONFIRMED
        assert guest.get_terms(pinned.term_cid).signed is True

        paid = guest.submit_draft(
            _draft(
                ActionKind.PAY_HOLD,
                "prop-pay",
                purpose="action:pay_hold",
                recipient="alex",
                term_cid=pinned.term_cid,
            ),
            idempotency_key="guest-pay",
        )
        assert ReasonCode.TERMS_NOT_PINNED not in paid.reason_codes
        assert paid.decision is not Decision.DENY


@pytest.mark.unit
def test_armed_lost_ack_applies_to_the_next_draft_only() -> None:
    """An armed lost acknowledgement drops the next dispatched draft, then clears."""
    node = build_act1_stub_node(start_mode="fresh")
    with _client(node, "http://sam-node:7100") as client:
        client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER],
                recipient_rules=["alex"],
                purpose_rules=["action:discover"],
                data_scope=["action:unspecified"],
                per_asset_limits=[
                    AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount="1")
                ],
                window_epochs="168",
                expires_at="169",
            ),
            idempotency_key="ack-mandate",
        )
        node.approve_mandate_request()
        node.arm_lost_ack()
        dropped = client.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-drop", purpose="action:discover", recipient="alex"),
            idempotency_key="ack-drop",
        )
        assert dropped.decision is Decision.INDETERMINATE
        assert dropped.stage is Stage.UNKNOWN
        assert dropped.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
        followed = client.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-next", purpose="action:discover", recipient="alex"),
            idempotency_key="ack-next",
        )
        assert followed.decision is Decision.ALLOW
        assert followed.stage is Stage.CONFIRMED

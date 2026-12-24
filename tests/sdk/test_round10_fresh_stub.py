"""Round 10: fresh stub records the real node's Act 1 order and refusals.

The stub is a recording, not the proof. These tests fail while fresh mode is
more permissive than ``protocol/wwaa_services/agent_node/``. Legacy recordings
stay permissive so existing application tests still run. A term-bound draft's
``app_terms`` comparison uses canonical JSON as a stand-in for ``record_digest``.
``statement_digest`` values are minted fixture digests. ``open_sealed`` treats a
ledger hold in OPEN, FROZEN, SETTLED, or RELEASED as final, matching
``sealed.py`` ``_has_finalized_hold``. A non-payee ``HOLD_RELEASE`` is
``PRINCIPAL_MISMATCH``, the code the ledger uses when the signer is not the payee.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager

import pytest
from pydantic import ValidationError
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
    SealedCreateRequest,
    Stage,
    SubState,
    TermsDraftRequest,
    TermsHoldLine,
    VerificationUnavailableError,
)
from wwaa_app_sdk.models import HoldUpdatedPayload

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node
from tests.stubnode.server import StubNode

_HEX_OP = re.compile(r"^[0-9a-f]{128}$")
_LIEN = "313418"
_LIEN_DISPLAY = "0.313418 KNC"
_PAYER_ACTIONS = (
    ActionKind.DISCOVER,
    ActionKind.QUOTE_ACCEPT,
    ActionKind.PAY_HOLD,
    ActionKind.OBSERVE,
)
_HOST_ACTIONS = (
    ActionKind.PUBLISH,
    ActionKind.QUOTE_OFFER,
    ActionKind.DELIVER_SEALED,
    ActionKind.OBSERVE,
    ActionKind.HOLD_RELEASE,
)
_OFFER_BODY = {"title": "Canal flat", "region_coarse": "lakes"}


def _client(node: StubNode, base_url: str) -> AgentClient:
    return AgentClient(base_url, node.token, transport=node.transport())


def _draft(
    action: ActionKind,
    proposal_id: str,
    *,
    purpose: str,
    recipient: str,
    term_cid: str | None = None,
    app_terms: AppTermsObject | None = None,
) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose=purpose,
        data_scope=["action:unspecified"],
        recipient_authority_id=recipient,
        proposed_params=DraftProposedParams(term_cid=term_cid, app_terms=app_terms),
        expires_at="168",
    )


def _hold(
    hold_id: str,
    amount: str,
    rule: str,
    *,
    action: str,
    slot: str | None,
    window: str | None,
) -> TermsHoldLine:
    return TermsHoldLine(
        hold_id=hold_id,
        amount=amount,
        release_rule_digest=rule,
        max_hold_epochs="168",
        default_action=action,
        claim_window_epochs=window,
        settle_slot=slot,
    )


def _events(client: AgentClient) -> list:
    return client.get_events(wait_ms=0, limit=50).events


def _of(events: Sequence, kind: str) -> list:
    return [event for event in events if event.kind == kind]


def _approve(
    node: StubNode,
    client: AgentClient,
    actions: Sequence[ActionKind],
    *,
    key: str,
    recipients: list[str],
    limit: str,
) -> None:
    requested = client.request_mandate(
        MandateRequestInput(
            allowed_actions=list(actions),
            recipient_rules=recipients,
            purpose_rules=["action:discover"],
            data_scope=["action:unspecified"],
            per_asset_limits=[AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount=limit)],
            window_epochs="168",
            expires_at="720",
        ),
        idempotency_key=key,
    )
    node.approve_mandate_request(requested.approval.approval_request_digest)


@contextmanager
def _linked() -> Iterator[tuple[StubNode, StubNode, AgentClient, AgentClient]]:
    payer = build_act1_stub_node(start_mode="fresh")
    provider = build_act1_provider_stub_node(start_mode="fresh")
    provider.link_peer(payer)
    with _client(payer, "http://sam-node:7100") as guest, _client(provider, "http://alex-node:7100") as host:
        yield payer, provider, guest, host


def _publish(host: AgentClient, provider: StubNode) -> tuple[str, str]:
    schema = host.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object", "title": "Offer"}),
        idempotency_key="r10-schema",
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
            app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body=dict(_OFFER_BODY)),
        ),
        idempotency_key="r10-terms",
    )
    _approve(
        provider,
        host,
        _HOST_ACTIONS,
        key="r10-host-mandate",
        recipients=["sam", "maya"],
        limit="0",
    )
    host.submit_draft(
        _draft(
            ActionKind.PUBLISH,
            "prop-r10-pub",
            purpose="app:draft",
            recipient="sam",
            term_cid=pinned.term_cid,
        ),
        idempotency_key="r10-pub",
    )
    return pinned.term_cid, schema.app_schema_cid


def _guest_mandate(
    payer: StubNode,
    guest: AgentClient,
    actions: Sequence[ActionKind] = _PAYER_ACTIONS,
    *,
    key: str = "r10-guest-mandate",
) -> None:
    _approve(payer, guest, actions, key=key, recipients=["alex", "maya"], limit=act1.ACT1_MANDATE_LIMIT)


def _accept(guest: AgentClient, term_cid: str, *, key: str = "r10-accept", app_terms=None):
    return guest.submit_draft(
        _draft(
            ActionKind.QUOTE_ACCEPT,
            "prop-" + key,
            purpose="action:quote_accept",
            recipient="alex",
            term_cid=term_cid,
            app_terms=app_terms,
        ),
        idempotency_key=key,
    )


def _pay(guest: AgentClient, term_cid: str, *, key: str = "r10-pay", app_terms=None):
    return guest.submit_draft(
        _draft(
            ActionKind.PAY_HOLD,
            "prop-" + key,
            purpose="action:pay_hold",
            recipient="alex",
            term_cid=term_cid,
            app_terms=app_terms,
        ),
        idempotency_key=key,
    )


def _observe(
    client: AgentClient,
    term_cid: str,
    *,
    key: str,
    purpose: str,
    recipient: str,
):
    return client.submit_draft(
        _draft(
            ActionKind.OBSERVE,
            "prop-" + key,
            purpose=purpose,
            recipient=recipient,
            term_cid=term_cid,
        ),
        idempotency_key=key,
    )


def _assert_hex(operation_id: str) -> None:
    assert _HEX_OP.fullmatch(operation_id), operation_id


@pytest.mark.unit
def test_generated_hold_updated_requires_bond_lien_display_twin() -> None:
    """The SDK model accepts the lien amount only together with its display twin."""
    HoldUpdatedPayload.model_validate(
        {"state": "SETTLED", "bond_lien_released": _LIEN, "bond_lien_released_display": _LIEN_DISPLAY}
    )
    with pytest.raises(ValidationError):
        HoldUpdatedPayload.model_validate({"state": "SETTLED", "bond_lien_released": _LIEN})


@pytest.mark.unit
def test_fresh_operation_ids_are_128_hex_and_legacy_ids_stay_short() -> None:
    """Fresh mode mints 128 lowercase hex ids. Legacy recordings keep op-act1-N."""
    fresh = build_act1_stub_node(start_mode="fresh")
    with _client(fresh, "http://sam-node:7100") as guest:
        _guest_mandate(fresh, guest, (ActionKind.DISCOVER,), key="r10-id-mandate")
        allowed = guest.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-fresh-id", purpose="action:discover", recipient="alex"),
            idempotency_key="r10-fresh-id",
        )
    _assert_hex(allowed.operation_id)

    legacy = build_act1_stub_node()
    with _client(legacy, "http://sam-node:7100") as guest:
        short = guest.submit_draft(
            _draft(
                ActionKind.DISCOVER,
                "prop-legacy-id",
                purpose="action:discover",
                recipient=act1.ACT1_ALEX_ACCOUNT,
            ),
            idempotency_key="r10-legacy-id",
        )
    assert short.operation_id.startswith("op-act1-")


@pytest.mark.unit
def test_term_bound_app_terms_mismatch_is_deny_with_no_signer_call() -> None:
    """A different app_terms body is TERM_CID_MISMATCH before the lost ack is consumed."""
    with _linked() as (payer, provider, guest, host):
        term_cid, schema_cid = _publish(host, provider)
        _guest_mandate(payer, guest)
        mismatch = AppTermsObject(app_schema_cid=schema_cid, body={"offer_ref": "guest-words"})
        verbatim = AppTermsObject(app_schema_cid=schema_cid, body=dict(_OFFER_BODY))
        payer.arm_lost_ack()
        denied = _accept(guest, term_cid, key="r10-mismatch", app_terms=mismatch)
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == [ReasonCode.TERM_CID_MISMATCH]
        assert denied.signer_invoked is False
        assert _of(_events(host), "notice.acceptance") == []

        dropped = _accept(guest, term_cid, key="r10-null-dropped")
        assert dropped.decision is Decision.INDETERMINATE
        assert dropped.sub_state is SubState.PENDING
        assert dropped.stage is Stage.UNKNOWN
        assert dropped.reason_codes == [ReasonCode.EFFECT_UNKNOWN]

        accepted = _accept(guest, term_cid, key="r10-verbatim", app_terms=verbatim)
        assert accepted.decision is Decision.ALLOW
        assert accepted.signer_invoked is True

        pay_denied = _pay(guest, term_cid, key="r10-pay-mismatch", app_terms=mismatch)
        assert pay_denied.decision is Decision.DENY
        assert pay_denied.reason_codes == [ReasonCode.TERM_CID_MISMATCH]
        assert pay_denied.signer_invoked is False
        paid = _pay(guest, term_cid, key="r10-pay-null")
        assert paid.decision is not Decision.DENY
        assert ReasonCode.TERM_CID_MISMATCH not in paid.reason_codes


@pytest.mark.unit
def test_quote_accept_pushes_notice_acceptance_the_provider_cannot_open() -> None:
    """QUOTE_ACCEPT tells the provider, and that operation id is not the provider's."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        accepted = _accept(guest, term_cid)
        assert accepted.decision is Decision.ALLOW
        assert accepted.stage is Stage.CONFIRMED
        _assert_hex(accepted.operation_id)
        notices = _of(_events(host), "notice.acceptance")
        assert len(notices) == 1
        notice = notices[0]
        assert notice.verification.sender_authority_id == "sam"
        assert notice.term_cid == term_cid
        assert notice.payload["term_cid"] == term_cid
        assert notice.payload["quote_digest"].startswith("s512:")
        assert notice.payload["max_total"] == act1.ACT1_TOTAL_LOCKED
        assert notice.payload["max_total_display"]
        with pytest.raises(NotFoundError):
            host.get_operation(notice.operation_id)


@pytest.mark.unit
def test_create_sealed_confirms_and_delivers_only_to_the_recipient() -> None:
    """create_sealed is CONFIRMED on the sender and sealed.received only on the recipient."""
    with _linked() as (_payer, _provider, guest, host):
        created = host.create_sealed(
            SealedCreateRequest(
                term_cid=act1.ACT1_TERM_CID,
                recipient_authority_id="sam",
                plaintext=dict(act1.ACT1_SEALED_PLAINTEXT),
                valid_not_before="0",
                valid_expires_at="168",
            ),
            idempotency_key="r10-seal",
        )
        assert created.stage is Stage.CONFIRMED
        assert created.decision is Decision.ALLOW
        _assert_hex(created.operation_id)
        assert created.sealed_id == "sealed-" + created.operation_id[:24]

        sender_events = _events(host)
        updated = [
            event
            for event in _of(sender_events, "operation.updated")
            if event.payload.get("action_kind") == "DELIVER_SEALED"
        ]
        assert len(updated) == 1
        assert updated[0].payload["stage"] == "CONFIRMED"
        assert updated[0].payload["decision"] == "ALLOW"
        assert updated[0].payload["operation_id"] == created.operation_id
        assert "reconciled" not in updated[0].payload
        assert _of(sender_events, "sealed.received") == []

        received = _of(_events(guest), "sealed.received")
        assert len(received) == 1
        assert received[0].sealed_id == created.sealed_id
        assert received[0].verification.sender_authority_id == "alex"


@pytest.mark.unit
def test_pay_hold_and_its_reconcile_do_not_push_sealed_received() -> None:
    """Neither a direct PAY_HOLD nor reconciling a lost ack delivers the door code."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        paid = _pay(guest, term_cid)
        assert paid.decision is Decision.ALLOW
        assert paid.stage is Stage.CONFIRMED
        assert _of(_events(guest), "sealed.received") == []
        assert _of(_events(host), "sealed.received") == []

    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        payer.arm_lost_ack()
        dropped = _pay(guest, term_cid, key="r10-pay-drop")
        assert dropped.decision is Decision.INDETERMINATE
        assert dropped.sub_state is SubState.PENDING
        assert dropped.stage is Stage.UNKNOWN
        assert dropped.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
        assert _of(_events(guest), "sealed.received") == []
        reconciled = guest.reconcile_operation(dropped.operation_id, idempotency_key="r10-pay-recon")
        assert reconciled.stage is Stage.CONFIRMED
        assert reconciled.decision is Decision.ALLOW
        assert reconciled.action_kind is ActionKind.PAY_HOLD
        assert _of(_events(guest), "sealed.received") == []
        assert _of(_events(host), "sealed.received") == []


@pytest.mark.unit
def test_first_observe_requests_observation_and_does_not_settle() -> None:
    """The first OBSERVE asks the counterparty to co-sign and leaves both holds open."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        first = _observe(guest, term_cid, key="r10-obs-1", purpose="action:observe", recipient="alex")
        assert first.decision is Decision.ALLOW
        assert first.signer_invoked is True
        again = _observe(guest, term_cid, key="r10-obs-2", purpose="action:observe", recipient="alex")
        assert again.decision is Decision.ALLOW
        requests = _of(_events(host), "request.observation")
        assert len(requests) == 1
        assert requests[0].verification.sender_authority_id == "sam"
        assert requests[0].term_cid == term_cid
        assert requests[0].payload == {
            "term_cid": term_cid,
            "slot": "openstay:checkout_v1",
            "statement_digest": requests[0].payload["statement_digest"],
        }
        assert requests[0].payload["statement_digest"].startswith("s512:")
        assert len(requests[0].payload["statement_digest"]) == 5 + 128
        assert _of(_events(guest), "request.observation") == []
        for client in (guest, host):
            assert all(hold.state == "OPEN" for hold in client.list_holds().holds)
            assert [event for event in _of(_events(client), "hold.updated") if event.payload.get("state") == "SETTLED"] == []


@pytest.mark.unit
def test_observe_role_mismatch_is_data_scope_exceeded() -> None:
    """A second signer whose purpose differs from the first role is denied before the lost ack."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        _observe(guest, term_cid, key="r10-obs-role", purpose="action:observe", recipient="alex")
        provider.arm_lost_ack()
        denied = _observe(host, term_cid, key="r10-obs-other", purpose="action:other", recipient="sam")
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == [ReasonCode.DATA_SCOPE_EXCEEDED]
        assert denied.signer_invoked is False
        dropped = host.submit_draft(
            _draft(
                ActionKind.PUBLISH,
                "prop-r10-pub-2",
                purpose="app:draft",
                recipient="sam",
                term_cid=term_cid,
            ),
            idempotency_key="r10-pub-after-deny",
        )
        assert dropped.decision is Decision.INDETERMINATE
        assert dropped.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
        settled = [
            event
            for event in _of(_events(host), "hold.updated")
            if event.payload.get("state") == "SETTLED"
        ]
        assert settled == []


@pytest.mark.unit
def test_matching_cosign_settles_primary_with_bond_lien_released() -> None:
    """Two signers of the same role settle h1 only, with the lien pair, and no receipt yet."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        _observe(guest, term_cid, key="r10-cosign-sam", purpose="action:observe", recipient="alex")
        signed = _observe(host, term_cid, key="r10-cosign-alex", purpose="action:observe", recipient="sam")
        assert signed.decision is Decision.ALLOW
        assert signed.signer_invoked is True
        for client, operation_id in ((guest, True), (host, False)):
            settled = [
                event
                for event in _of(_events(client), "hold.updated")
                if event.payload.get("state") == "SETTLED"
            ]
            assert len(settled) == 1
            payload = settled[0].payload
            assert payload["hold_id"] == act1.ACT1_HOLD_PRIMARY_ID
            assert payload["payee_amount"] == act1.ACT1_PRIMARY_PRINCIPAL
            assert payload["demurrage"] == act1.ACT1_PRIMARY_DEMURRAGE
            assert payload["rebate"] == act1.ACT1_PRIMARY_REBATE
            assert payload["bond_lien_released"] == _LIEN
            for amount in ("payee_amount", "demurrage", "rebate", "bond_lien_released"):
                assert payload[f"{amount}_display"]
            assert payload["bond_lien_released_display"] == _LIEN_DISPLAY
            assert settled[0].verification.sender_authority_id == "ledger-sequencer"
            if operation_id:
                assert settled[0].operation_id
            else:
                assert settled[0].operation_id is None
            states = {hold.hold_id: hold.state for hold in client.list_holds().holds}
            assert states[act1.ACT1_HOLD_PRIMARY_ID] == "SETTLED"
            assert states[act1.ACT1_HOLD_SECONDARY_ID] == "OPEN"
            assert _of(_events(client), "receipt.final") == []


@pytest.mark.unit
def test_receipt_final_only_when_every_hold_is_terminal() -> None:
    """receipt.final follows the payer's RELEASED event, and only once h2 is terminal too."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        _observe(guest, term_cid, key="r10-final-sam", purpose="action:observe", recipient="alex")
        _observe(host, term_cid, key="r10-final-alex", purpose="action:observe", recipient="sam")
        assert _of(_events(guest), "receipt.final") == []
        assert _of(_events(host), "receipt.final") == []
        released = host.submit_draft(
            _draft(
                ActionKind.HOLD_RELEASE,
                "prop-r10-release",
                purpose="action:release",
                recipient="sam",
                term_cid=term_cid,
            ),
            idempotency_key="r10-release",
        )
        assert released.decision is Decision.ALLOW
        payer_events = _events(guest)
        released_at = next(
            index
            for index, event in enumerate(payer_events)
            if event.kind == "hold.updated" and event.payload.get("state") == "RELEASED"
        )
        receipt_at = next(index for index, event in enumerate(payer_events) if event.kind == "receipt.final")
        assert released_at < receipt_at
        released_event = payer_events[released_at]
        assert released_event.payload["returned"] == act1.ACT1_SECONDARY_RETURNED
        assert released_event.payload["returned_display"] == "100.044747 KNC"
        assert released_event.payload["hold_id"] == act1.ACT1_HOLD_SECONDARY_ID
        assert "bond_lien_released" not in released_event.payload
        assert released_event.verification.sender_authority_id == "ledger-sequencer"
        receipt = payer_events[receipt_at]
        assert receipt.payload["payer_net_cost"] == act1.ACT1_PAYER_NET_COST
        assert receipt.verification.sender_authority_id == "ledger-sequencer"
        assert _of(_events(host), "receipt.final") == []


@pytest.mark.unit
def test_hold_release_is_payee_to_payer_only() -> None:
    """The payer cannot release, and the payee cannot address anyone but the payer."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(
            payer,
            guest,
            (*_PAYER_ACTIONS, ActionKind.HOLD_RELEASE),
            key="r10-payer-release-mandate",
        )
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        payer.arm_lost_ack()
        payer_denied = guest.submit_draft(
            _draft(
                ActionKind.HOLD_RELEASE,
                "prop-r10-payer-release",
                purpose="action:release",
                recipient="alex",
                term_cid=term_cid,
            ),
            idempotency_key="r10-payer-release",
        )
        assert payer_denied.decision is Decision.DENY
        assert payer_denied.reason_codes == [ReasonCode.PRINCIPAL_MISMATCH]
        assert payer_denied.signer_invoked is False
        still_armed = guest.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-r10-after-payer-release", purpose="action:discover", recipient="alex"),
            idempotency_key="r10-after-payer-release",
        )
        assert still_armed.decision is Decision.INDETERMINATE

        provider.arm_lost_ack()
        wrong_recipient = host.submit_draft(
            _draft(
                ActionKind.HOLD_RELEASE,
                "prop-r10-release-maya",
                purpose="action:release",
                recipient="maya",
                term_cid=term_cid,
            ),
            idempotency_key="r10-release-maya",
        )
        assert wrong_recipient.decision is Decision.DENY
        assert wrong_recipient.reason_codes == [ReasonCode.RECIPIENT_NOT_ALLOWED]
        assert wrong_recipient.signer_invoked is False


@pytest.mark.unit
def test_open_sealed_hides_unknown_senders_and_unfinalized_holds() -> None:
    """Unknown and non-recipient opens are 404. Before a ledger hold exists, open is 503."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        created = host.create_sealed(
            SealedCreateRequest(
                term_cid=term_cid,
                recipient_authority_id="sam",
                plaintext=dict(act1.ACT1_SEALED_PLAINTEXT),
                valid_not_before="0",
                valid_expires_at="168",
            ),
            idempotency_key="r10-open-seal",
        )
        with pytest.raises(NotFoundError) as missing:
            guest.open_sealed("sealed-unknown", purpose="openstay:access", idempotency_key="r10-open-missing")
        assert missing.value.status_code == 404
        with pytest.raises(NotFoundError) as sender:
            host.open_sealed(created.sealed_id, purpose="openstay:access", idempotency_key="r10-open-sender")
        assert sender.value.status_code == 404
        with pytest.raises(VerificationUnavailableError) as early:
            guest.open_sealed(created.sealed_id, purpose="openstay:access", idempotency_key="r10-open-early")
        assert early.value.status_code == 503
        assert "cannot open sealed delivery before its hold is finalized" in early.value.detail

        _pay(guest, term_cid)
        opened = guest.open_sealed(created.sealed_id, purpose="openstay:access", idempotency_key="r10-open-ok")
        assert opened.plaintext == act1.ACT1_SEALED_PLAINTEXT


@pytest.mark.unit
def test_reconcile_of_a_non_pay_hold_emits_one_reconciled_update() -> None:
    """UNKNOWN to CONFIRMED on a discover emits one operation.updated and does not open holds."""
    node = build_act1_stub_node(start_mode="fresh")
    with _client(node, "http://sam-node:7100") as guest:
        _guest_mandate(node, guest, (ActionKind.DISCOVER,), key="r10-recon-mandate")
        node.arm_lost_ack()
        dropped = guest.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-r10-recon", purpose="action:discover", recipient="alex"),
            idempotency_key="r10-recon-drop",
        )
        before = _of(_events(guest), "operation.updated")
        reconciled = guest.reconcile_operation(dropped.operation_id, idempotency_key="r10-recon")
        after = _events(guest)
        updates = _of(after, "operation.updated")
        assert reconciled.stage is Stage.CONFIRMED
        assert reconciled.decision is Decision.ALLOW
        assert reconciled.action_kind is ActionKind.DISCOVER
        assert len(updates) == len(before) + 1
        assert updates[-1].payload == {
            "operation_id": dropped.operation_id,
            "action_kind": "DISCOVER",
            "stage": "CONFIRMED",
            "decision": "ALLOW",
            "reconciled": True,
        }
        assert _of(after, "sealed.received") == []
        assert _of(after, "hold.updated") == []


@pytest.mark.unit
def test_provider_learns_open_holds_only_after_pay_hold() -> None:
    """The payee sees one OPEN hold.updated per line once PAY_HOLD is final, not at acceptance."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        assert host.list_holds().holds == []
        assert _of(_events(host), "hold.updated") == []
        paid = _pay(guest, term_cid)
        assert paid.decision is Decision.ALLOW
        opened = _of(_events(host), "hold.updated")
        assert len(opened) == 2
        by_id = {event.payload["hold_id"]: event for event in opened}
        assert set(by_id) == {act1.ACT1_HOLD_PRIMARY_ID, act1.ACT1_HOLD_SECONDARY_ID}
        expected = {
            act1.ACT1_HOLD_PRIMARY_ID: (act1.ACT1_PRIMARY_PRINCIPAL, act1.ACT1_PRIMARY_LOCKED),
            act1.ACT1_HOLD_SECONDARY_ID: (act1.ACT1_SECONDARY_PRINCIPAL, act1.ACT1_SECONDARY_LOCKED),
        }
        for hold_id, (principal, locked) in expected.items():
            payload = by_id[hold_id].payload
            assert payload["state"] == "OPEN"
            assert payload["principal_amount"] == principal
            assert payload["locked_amount"] == locked
            assert payload["principal_amount_display"]
            assert payload["locked_amount_display"]
            assert "hold_ids" not in payload
            assert by_id[hold_id].operation_id is None
            assert by_id[hold_id].verification.sender_authority_id == "ledger-sequencer"
            assert by_id[hold_id].term_cid == term_cid
        listed = {hold.hold_id: hold.state for hold in host.list_holds().holds}
        assert listed == {
            act1.ACT1_HOLD_PRIMARY_ID: "OPEN",
            act1.ACT1_HOLD_SECONDARY_ID: "OPEN",
        }


@pytest.mark.unit
def test_draft_delay_knob_sleeps_before_the_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    """Apps can point the stub at a draft delay without waiting on a wall clock."""
    import tests.stubnode.server as server

    calls: list[float] = []

    def _sleep(seconds: float) -> None:
        calls.append(seconds)

    if hasattr(server, "time"):
        monkeypatch.setattr(server.time, "sleep", _sleep)
    else:
        monkeypatch.setattr(server, "time", type("time", (), {"sleep": staticmethod(_sleep)})(), raising=False)
    node = build_act1_stub_node(start_mode="fresh")
    node.draft_delay_s = 1.25
    with _client(node, "http://sam-node:7100") as guest:
        _guest_mandate(node, guest, (ActionKind.DISCOVER,), key="r10-delay-mandate")
        guest.submit_draft(
            _draft(ActionKind.DISCOVER, "prop-r10-delay", purpose="action:discover", recipient="alex"),
            idempotency_key="r10-delay",
        )
    assert calls == [1.25]


@pytest.mark.unit
def test_fresh_act1_order_accept_pay_seal_observe_settle_release_receipt() -> None:
    """Accept, pay, door code to the payer only, co-sign, settle, release, then the receipt."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        accepted = _accept(guest, term_cid, key="r10-e2e-accept")
        paid = _pay(guest, term_cid, key="r10-e2e-pay")
        sealed = host.create_sealed(
            SealedCreateRequest(
                term_cid=term_cid,
                recipient_authority_id="sam",
                plaintext=dict(act1.ACT1_SEALED_PLAINTEXT),
                valid_not_before="0",
                valid_expires_at="168",
            ),
            idempotency_key="r10-e2e-seal",
        )
        observed = _observe(guest, term_cid, key="r10-e2e-sam", purpose="action:observe", recipient="alex")
        cosigned = _observe(host, term_cid, key="r10-e2e-alex", purpose="action:observe", recipient="sam")
        released = host.submit_draft(
            _draft(
                ActionKind.HOLD_RELEASE,
                "prop-r10-e2e-release",
                purpose="action:release",
                recipient="sam",
                term_cid=term_cid,
            ),
            idempotency_key="r10-e2e-release",
        )
        for operation_id in (
            accepted.operation_id,
            paid.operation_id,
            sealed.operation_id,
            observed.operation_id,
            cosigned.operation_id,
            released.operation_id,
        ):
            _assert_hex(operation_id)

        assert _of(_events(host), "notice.acceptance")[0].verification.sender_authority_id == "sam"
        assert _of(_events(host), "sealed.received") == []
        payer_received = _of(_events(guest), "sealed.received")
        assert len(payer_received) == 1
        assert payer_received[0].verification.sender_authority_id == "alex"
        assert _of(_events(host), "request.observation")[0].verification.sender_authority_id == "sam"

        payer_states = {hold.hold_id: hold.state for hold in guest.list_holds().holds}
        assert payer_states[act1.ACT1_HOLD_PRIMARY_ID] == "SETTLED"
        assert payer_states[act1.ACT1_HOLD_SECONDARY_ID] == "RELEASED"
        settled = next(
            event
            for event in _of(_events(guest), "hold.updated")
            if event.payload.get("state") == "SETTLED"
        )
        assert settled.payload["bond_lien_released"] == _LIEN
        assert settled.payload["bond_lien_released_display"] == _LIEN_DISPLAY

        payer_events = _events(guest)
        kind_order = [event.kind for event in payer_events]
        assert kind_order.index("sealed.received") < kind_order.index("receipt.final")
        released_at = next(
            index
            for index, event in enumerate(payer_events)
            if event.kind == "hold.updated" and event.payload.get("state") == "RELEASED"
        )
        assert released_at < kind_order.index("receipt.final")
        assert _of(_events(host), "receipt.final") == []
        assert _of(payer_events, "receipt.final")[0].payload["payer_net_cost"] == act1.ACT1_PAYER_NET_COST

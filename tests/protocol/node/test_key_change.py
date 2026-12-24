"""An owner stops a stolen working key: real console, real cold device, real ledger.

The thief holds a copy of the key file of Sam's signer. Until Sam's cold root has signed for a new
key, the ledger takes the thief's signature for Sam's own.
"""

from __future__ import annotations

import contextlib
import re
import secrets
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.mandates import keyset_commitment, keyset_with_new_key
from wwaa_core.types import example_for, validate
from wwaa_core.types.signing import KeyRole
from wwaa_core.wwap.envelope import attach_signature, prepare_signed_context, unsigned_envelope
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BundleExportRequest,
    BundleImportRequest,
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import (
    ServiceClientError,
    ServiceProblemError,
    SyncASGITransport,
)
from wwaa_services.agent_node.runtime.approvals import _KEY_CHANGE_OPEN_EPOCHS
from wwaa_services.agent_node.runtime.bundle_checks import verify_bundle
from wwaa_services.isolated_signer.client import SignerClientError
from wwaa_services.isolated_signer.daemon.keystore import SignerKeyStore, StoredKey, _load_key
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerOpRequest, PolicyUpdateRequest
from wwaa_services.owner_console.app import create_app
from wwaa_services.owner_console.security import ConsoleProblemError
from wwaa_services.owner_console.service import _SignedDeliveryTimeout

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster, _stop_proc
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS

HOLD, SLICE = "hold-act1-secondary", 1_000_000


class Rig:
    """Sam has paid Alex, and somebody has copied the working key of Sam's signer."""

    def __init__(self, cluster: NodeTestCluster, keys_dir: Path) -> None:
        self.cluster, self.keys_dir, self.count = cluster, keys_dir, 0
        self.stolen = self.key_file()
        self.term_cid = self.pay()

    def pay(self) -> str:
        return _setup_open_act1_holds(self.cluster, suffix="key").term_cid

    def key_file(self) -> StoredKey:
        return _load_key(self.keys_dir / "delegate.key", KeyRole.DELEGATE, SUITE_SLH_DSA_128F)

    def status(self) -> Any:
        return self.cluster.ledger_client.get_account_status("sam")

    def thief(self, *, policy_epoch: str | None = None) -> tuple[str, list[ReasonCode]]:
        """Block a part of Sam's payment with the stolen key. ``policy_epoch`` states an earlier epoch."""
        self.count += 1
        name, status = f"thief-{self.count}", self.status()
        payload = {
            "schema": "wwaa-poc/dispute.case_intent/1", "case_id": name, "hold_id": HOLD,
            "term_cid": self.term_cid, "claimant_authority_id": "sam", "respondent_authority_id": "alex",
            "asset_id": FIXTURE_ASSET_ID, "exponent": 6, "held_amount": str(SLICE),
            "alleged_rule": "poc:rule", "evidence_digest": "s512:" + "0d" * 64, "opened_at": status.observed_epoch,
        }
        material = prepare_signed_context(
            suite_id=self.stolen.suite_id, execution_domain_digest=status.execution_domain_digest,
            account_id="sam", policy_epoch=policy_epoch or status.policy_state["policy_epoch"],
            authority_id="delegate-sam", audience=self.cluster.genesis.ledger_issuer(), operation_id=name,
            nonce=secrets.token_bytes(16), not_before=0, expires_at=10_000,
            keyset_commitment=status.policy_state["keyset_commitment"],
            payload_type="dispute.case_intent", payload=payload,
        )
        envelope = attach_signature(
            unsigned_envelope("dispute.case_intent", payload), material, key_id=self.stolen.key_id,
            signature=pq_sign(self.stolen.suite_id, self.stolen.secret_key, material.canonical_bytes),
        )
        answer = self.cluster.ledger_client.submit_ledger_op(
            LedgerOpRequest(operation_id=name, envelope=envelope, wait_ms=0), idempotency_key=name
        )
        return answer.status, answer.reason_codes

    def thief_at_the_border_of_alex(self) -> list[ReasonCode]:
        """Send Alex's node a route request in Sam's name. Return why it is refused, or nothing."""
        self.count += 1
        status, payload = self.status(), example_for("route.interest")
        material = prepare_signed_context(
            suite_id=self.stolen.suite_id, execution_domain_digest=status.execution_domain_digest,
            account_id="sam", policy_epoch=status.policy_state["policy_epoch"], authority_id="delegate-sam",
            audience="alex", operation_id=f"border-{self.count}", nonce=secrets.token_bytes(16), not_before=0,
            expires_at=160, keyset_commitment=status.policy_state["keyset_commitment"],
            payload_type="route.interest", payload=payload,
        )
        envelope = attach_signature(
            unsigned_envelope("route.interest", payload), material, key_id=self.stolen.key_id,
            signature=pq_sign(self.stolen.suite_id, self.stolen.secret_key, material.canonical_bytes),
        )
        try:
            self.cluster.alex.border_client.post_route_interest(envelope)
        except ServiceClientError as refused:
            return list(refused.reason_codes)
        return []

    def draft(self, node: Any, name: str, kind: ActionKind = ActionKind.OBSERVE) -> DraftDecisionResponse:
        self.count += 1
        return node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=name, action_kind=kind,
                recipient_authority_id="alex" if node is self.cluster.sam else "sam",
                purpose="openstay:checkout", data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=self.term_cid), expires_at="200",
            ),
            idempotency_key=f"{name}-{self.count}",
        )

    def new_mandate(self) -> None:
        self.count += 1
        asked = self.cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.OBSERVE], recipient_rules=["alex"],
                purpose_rules=["openstay:checkout"], data_scope=["openstay:terms_summary"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="1000000")],
                fee_limits=[], window_epochs="200", expires_at="200",
            ),
            idempotency_key=f"mandate-{self.count}",
        )
        done = self.cluster.approve_via_owner_console(self.cluster.sam, asked.approval.approval_request_digest)
        assert done.outcome == "APPROVED"

    def change_key(self) -> Any:
        """Let the owner ask for a new key and sign for it, as the console does behind its two buttons."""
        console = self.cluster.build_owner_console()
        digest = console.request_key_change("sam")
        card = console.fetch_verified_card(digest, expected_owner="sam")
        return console.approve_request(
            approval_request_digest=digest, approval_code=f"APPROVE-{secrets.token_hex(8)}", verified_card=card
        )

    def assert_changed(self, *, epoch: str = "2") -> None:
        """The ledger, the signer and the node's own list agree on one key, and it is not the stolen one."""
        status, active = self.status(), self.key_file().key_id
        assert status.policy_state["policy_epoch"] == status.keyset["policy_epoch"] == epoch
        assert status.keyset["delegate_key_ids"] == [active] != [self.stolen.key_id]
        assert self.cluster.sam.engine.signer.get_public("delegate", account_id="sam").key_id == active
        assert self.cluster.sam.signer_stats()["policy_epoch"] in {epoch, int(epoch)}
        assert [r.status for r in self.questions()] == ["APPROVED"] * (int(epoch) - 1)

    def questions(self) -> list[Any]:
        listed = self.cluster.sam.owner_client.list_approval_requests().requests
        return [row for row in listed if row.kind == "EPOCH_BUMP"]


def lose_the_answer(*_: Any, **__: Any) -> Any:
    raise _SignedDeliveryTimeout(
        status=504, code="VERIFICATION_UNAVAILABLE", title="lost", detail="the node did not answer"
    )


@pytest.fixture()
def rig(tmp_path: Path, crypto_cluster: SessionCryptoCluster) -> Iterator[Rig]:
    """A signer of its own for Sam: the key change is durable, and other tests share the usual one."""
    signer = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "signer")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "cluster", crypto=crypto_cluster, sam_signer_override=signer, use_real_ledger=True
    )
    try:
        yield Rig(cluster, signer.keys_dir)
    finally:
        cluster.close()
        _stop_proc(signer.proc)


def test_the_owner_stops_a_stolen_key_from_the_page(rig: Rig) -> None:
    cluster = rig.cluster
    assert rig.thief() == ("FINAL", []), "the test proves nothing if the thief can do nothing"
    assert rig.thief_at_the_border_of_alex() == []
    adjudicator = rig.status().keyset["adjudicator_key_ids"]

    def fields(html: str) -> dict[str, str]:
        return dict(re.findall(r'<input[^>]*name="([a-z_]+)"[^>]*value="([^"]*)"', html))

    app = create_app(cluster.build_owner_console())
    with httpx.Client(transport=SyncASGITransport(app), base_url="http://owner.localhost:8088",
                      headers={"Origin": "http://owner.localhost:8088"}) as page:
        assert 'action="/inbox/key-change"' not in page.get("/inbox").text
        inbox = page.get("/inbox?owner=sam").text
        form = inbox.split('action="/inbox/key-change"')[1].split("</form>")[0]
        assert page.post("/inbox/key-change", data={"owner": "sam"}).status_code == 403
        sent = page.post("/inbox/key-change", data=fields(form))
        assert sent.status_code == 303
        assert rig.thief_at_the_border_of_alex() == [], "nothing changes before the owner has signed"
        card = page.get(sent.headers["location"]).text
        pending = _load_key(rig.keys_dir / "delegate_pending.key", KeyRole.DELEGATE, SUITE_SLH_DSA_128F)
        assert rig.stolen.key_id in card and pending.key_id in card
        [code] = re.findall(r'id="approval-code-display"><bdi>([^<]+)<', card)
        done = page.post(sent.headers["location"].split("?")[0],
                         data={**fields(card), "decision": "approve", "approval_code": code})
        assert done.status_code == 200, done.text

    rig.assert_changed()
    assert rig.key_file().key_id == pending.key_id
    assert rig.status().keyset["adjudicator_key_ids"] == adjudicator
    assert rig.thief(policy_epoch="1") == ("REJECTED", [ReasonCode.POLICY_EPOCH_SUPERSEDED])
    assert rig.thief() == ("REJECTED", [ReasonCode.KEY_NOT_IN_KEYSET])
    assert ReasonCode.KEY_NOT_IN_KEYSET in rig.thief_at_the_border_of_alex()

    # Sam's agent works on after a new mandate, and what was agreed before is settled.
    old = rig.draft(cluster.sam, "old-mandate")
    assert (old.decision, old.signer_invoked) == (Decision.DENY, False)
    rig.new_mandate()
    cluster.advance_clock(72)
    for node in (cluster.sam, cluster.alex):
        seen = rig.draft(node, f"seen-{node.account_id}")
        assert (seen.decision, seen.stage) == (Decision.ALLOW, Stage.CONFIRMED), seen.reason_codes
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"

    # And once more: the second change names the first as the one before it.
    rig.stolen = rig.key_file()
    assert rig.change_key().outcome == "APPROVED"
    rig.assert_changed(epoch="3")
    assert rig.thief() == ("REJECTED", [ReasonCode.KEY_NOT_IN_KEYSET])


def test_without_a_ledger_of_its_own_the_console_leaves_the_change_to_the_node(rig: Rig) -> None:
    digest = rig.cluster.sam.owner_client.request_key_change().approval_request_digest
    done = rig.cluster.approve_via_owner_console(rig.cluster.sam, digest, with_sequencer=False)
    assert done.outcome == "APPROVED"
    rig.assert_changed()


@pytest.mark.parametrize("later", ["at once", "after a restart", "after the request has ended"])
def test_a_node_that_missed_the_answer_takes_it_from_the_ledger(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, later: str
) -> None:
    with monkeypatch.context() as patch:
        patch.setattr("wwaa_services.owner_console.service.OwnerConsoleService._deliver_to_node", lose_the_answer)
        assert rig.change_key().outcome == "UNCONFIRMED"
    assert rig.thief() == ("REJECTED", [ReasonCode.KEY_NOT_IN_KEYSET]), "the thief is stopped all the same"
    assert rig.key_file().key_id == rig.stolen.key_id
    if later == "after a restart":
        rig.cluster.restart_node("sam")
    if later == "after the request has ended":
        rig.cluster.advance_clock(_KEY_CHANGE_OPEN_EPOCHS + 5)
    assert rig.draft(rig.cluster.sam, "next").decision is Decision.DENY
    rig.assert_changed()
    rig.new_mandate()
    assert rig.draft(rig.cluster.sam, "next-with-mandate").decision is Decision.ALLOW


@pytest.mark.parametrize("point", ["before the signer", "after the signer"])
def test_a_crash_of_the_node_between_ledger_and_signer_is_made_good(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    signer = rig.cluster.sam.engine.signer
    real = type(signer).apply_policy_update

    def crash(self: Any, **request: Any) -> Any:
        if point == "after the signer":
            assert real(self, **request).ok
        raise SignerClientError("the node stopped here")

    with monkeypatch.context() as patch:
        patch.setattr(type(signer), "apply_policy_update", crash)
        with pytest.raises(Exception, match=r"(?i)node|deliver|signer|internal"):
            rig.change_key()
    rig.cluster.restart_node("sam")
    assert rig.draft(rig.cluster.sam, "next").decision is Decision.DENY
    rig.assert_changed()


def test_a_signer_that_stops_while_it_changes_the_key_can_do_it_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SignerKeyStore(keys_dir=tmp_path / "keys")
    old, new = store.get_key(KeyRole.DELEGATE).key_id, store.prepare_rotation().key_id
    later = store.prepare_rotation().key_id
    change = {"policy_epoch": 2, "update_digest": "s512:" + "ab" * 64, "activate_key_id": new}

    def stop(*_: Any) -> None:
        raise OSError("stopped")

    for step in ("_save_key", "SignerKeyStore.save_state"):
        with monkeypatch.context() as patch, pytest.raises(OSError, match="stopped"):
            patch.setattr(f"wwaa_services.isolated_signer.daemon.keystore.{step}", stop)
            store.advance_policy(**change)
        store = SignerKeyStore(keys_dir=tmp_path / "keys")
        assert store.state.policy_epoch == 1
        assert store.get_key(KeyRole.DELEGATE).key_id == (old if step == "_save_key" else new)
        assert set(store.staged_delegates()) == {new, later}
    assert store.advance_policy(**change).key_id == new
    store = SignerKeyStore(keys_dir=tmp_path / "keys")
    assert (store.state.policy_epoch, store.staged_delegates()) == (2, {})
    assert store.get_key(KeyRole.DELEGATE).key_id == new


def test_a_node_without_the_request_still_takes_the_key_that_the_owner_signed_for(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as patch:
        patch.setattr("wwaa_services.owner_console.service.OwnerConsoleService._deliver_to_node", lose_the_answer)
        assert rig.change_key().outcome == "UNCONFIRMED"
    store = rig.cluster.sam.engine.store
    with store.write_tx():
        store._conn.execute("DELETE FROM approvals WHERE kind = 'EPOCH_BUMP'")
    assert rig.draft(rig.cluster.sam, "next").decision is Decision.DENY
    [enrolled] = rig.status().keyset["delegate_key_ids"]
    assert rig.key_file().key_id == enrolled != rig.stolen.key_id


def test_a_node_whose_signer_holds_no_enrolled_key_does_not_enter_the_epoch(
    rig: Rig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another device of the owner sees the change too. Its key has ended, and it must not pretend otherwise."""
    prepared = SignerKeyStore(keys_dir=tmp_path / "another-device").prepare_rotation()
    with monkeypatch.context() as patch:
        patch.setattr("wwaa_services.owner_console.service.OwnerConsoleService._deliver_to_node", lose_the_answer)
        patch.setattr(
            type(rig.cluster.sam.engine.signer), "prepare_rotation",
            lambda *_, **__: SimpleNamespace(ok=True, code=None, public_key=prepared.public_key),
        )
        assert rig.change_key().outcome == "UNCONFIRMED"
    assert rig.status().keyset["delegate_key_ids"] == [prepared.key_id]
    assert rig.draft(rig.cluster.sam, "next").decision is not Decision.ALLOW
    assert rig.key_file().key_id == rig.stolen.key_id
    assert str(rig.cluster.sam.signer_stats()["policy_epoch"]) == "1"


def test_the_node_looks_at_the_signers_key_and_not_only_at_its_answer(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The signer is another process. The change stays open as long as it shows a key that is not enrolled."""
    with monkeypatch.context() as patch:
        patch.setattr("wwaa_services.owner_console.service.OwnerConsoleService._deliver_to_node", lose_the_answer)
        assert rig.change_key().outcome == "UNCONFIRMED"
    with monkeypatch.context() as patch:
        patch.setattr(
            type(rig.cluster.sam.engine.signer), "get_public",
            lambda *_, **__: SimpleNamespace(ok=True, code=None, key_id=rig.stolen.key_id),
        )
        assert [row.status for row in rig.questions()] == ["PENDING"]
    rig.questions()
    rig.assert_changed()


def test_a_second_request_does_not_destroy_the_key_of_a_signed_one(rig: Rig) -> None:
    """The owner signs in one window. In another one they had said no and asked once more."""
    signing, other = rig.cluster.build_owner_console(), rig.cluster.build_owner_console()
    first = signing.request_key_change("sam")
    card = signing.fetch_verified_card(first, expected_owner="sam")
    assert other.decline_request(approval_request_digest=first).outcome == "REJECTED"
    second = other.request_key_change("sam")
    assert second != first
    with contextlib.suppress(ConsoleProblemError):  # The node has the owner's no and refuses the delivery.
        signing.approve_request(
            approval_request_digest=first, approval_code=f"APPROVE-{secrets.token_hex(8)}", verified_card=card
        )
    [enrolled] = rig.status().keyset["delegate_key_ids"]
    assert enrolled == card.policy_transition.new_delegate_key_id
    assert rig.draft(rig.cluster.sam, "next").decision is Decision.DENY
    assert rig.key_file().key_id == enrolled
    rig.new_mandate()
    assert rig.draft(rig.cluster.sam, "next-with-mandate").decision is Decision.ALLOW
    assert rig.change_key().outcome == "APPROVED"


def test_an_open_request_keeps_the_key_that_it_names(rig: Rig) -> None:
    node = rig.cluster.sam
    first = node.owner_client.request_key_change()
    assert node.owner_client.request_key_change() == first
    rig.cluster.advance_clock(_KEY_CHANGE_OPEN_EPOCHS)
    second = node.owner_client.request_key_change()
    assert second.approval_request_digest != first.approval_request_digest
    with pytest.raises(Exception, match="(?i)expired"):
        rig.cluster.approve_via_owner_console(node, first.approval_request_digest)
    done = rig.cluster.approve_via_owner_console(node, second.approval_request_digest)
    assert done.outcome == "APPROVED"
    assert rig.status().keyset["delegate_key_ids"] == [rig.key_file().key_id] != [rig.stolen.key_id]


def test_the_owners_no_changes_nothing(rig: Rig) -> None:
    console = rig.cluster.build_owner_console()
    digest = console.request_key_change("sam")
    assert console.decline_request(approval_request_digest=digest).outcome == "REJECTED"
    assert rig.thief() == ("FINAL", [])
    assert rig.key_file().key_id == rig.stolen.key_id
    assert rig.change_key().outcome == "APPROVED"
    assert rig.thief() == ("REJECTED", [ReasonCode.KEY_NOT_IN_KEYSET])


@pytest.mark.parametrize("fault", ["no keyset", "keyset of the epoch before", "adjudicator_key_ids", "kem_key_id"])
def test_the_ledger_takes_no_epoch_that_would_lock_the_account(rig: Rig, fault: str) -> None:
    """Such an update once passed. No mandate of the account could be verified after it.

    And the owner's card shows no other key than the working one, so no other key may change with it.
    """
    status = rig.status()
    keyset = dict(status.keyset)
    if fault == "no keyset":
        keyset = keyset_with_new_key(keyset, keyset["delegate_key_ids"][0])
    elif fault in keyset:
        nomad = rig.cluster.genesis.runtimes["nomad"]
        other = {"adjudicator_key_ids": [nomad.adjudicator_key.key_id], "kem_key_id": nomad.kem_key.key_id}
        assert keyset[fault] != other[fault]
        keyset = {**keyset_with_new_key(keyset, nomad.delegate_key_id), fault: other[fault]}
    body = validate("auth.policy_update", {
        "schema": "wwaa-poc/auth.policy_update/1", "account_id": "sam", "expected_policy_epoch": "1",
        "policy_epoch": "2", "active_policy_root": status.policy_state["active_policy_root"],
        "predecessor_update_digest": None, "keyset_commitment": keyset_commitment(keyset),
    })
    signature = sign_with_cold_root(rig, body)
    with pytest.raises(LedgerClientError) as refused:
        rig.cluster.ledger_client.submit_policy_update(
            PolicyUpdateRequest(record_type="auth.policy_update", body=body, signature=signature,
                                new_keyset=None if fault == "no keyset" else keyset, wait_ms=0),
            idempotency_key="locks-the-account",
        )
    assert ReasonCode.KEY_NOT_IN_KEYSET in refused.value.reason_codes
    assert rig.status().policy_state["policy_epoch"] == "1"


def sign_with_cold_root(rig: Rig, body: dict[str, Any]) -> dict[str, Any]:
    from tests.protocol.ledger_service.conftest import sign_cold_policy_update

    return sign_cold_policy_update(
        SimpleNamespace(cold=rig.cluster.crypto.cold), rig.cluster.genesis, account_id="sam",
        record_type="auth.policy_update", body=body, policy_epoch_for_ctx=1,
        keyset_commitment=rig.status().policy_state["keyset_commitment"],
        approval_code=f"CODE-{secrets.token_hex(6)}",
    )


class Moving(Rig):
    """Sam has paid with one hold, disputes a part of it, and wants to go on with another client."""

    def mandate(self, actions: list[ActionKind], purposes: list[str], scope: list[str], authority: str) -> None:
        asked = self.cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=actions, recipient_rules=["alex"], purpose_rules=purposes, data_scope=scope,
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
                fee_limits=[], budget_authority_id=authority, window_epochs="200", expires_at="200",
            ),
            idempotency_key=authority,
        )
        self.cluster.approve_via_owner_console(self.cluster.sam, asked.approval.approval_request_digest)

    def pay(self) -> str:
        cluster = self.cluster
        cluster.ensure_alex_provider_mandate()
        self.mandate([ActionKind.DISPUTE_SUBMIT], ["poc:dispute"], ["poc:dispute"], "budget-dispute")
        self.mandate(
            [ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD, ActionKind.EXPORT_STATE],
            ["openstay:book", "action:export_state"], ["openstay:terms_summary"], "budget-pay",
        )
        app = cluster.alex.app_client
        schema = app.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="move-schema"
        )
        terms = app.registered_act1_terms()
        line = {**terms["holds"][1], "default_action": "release", "claim_window_epochs": "24"}
        terms.update(
            holds=[line], price=line["amount"], bond_ref=next(iter(cluster.genesis.initial_bond_terms))
        )
        cid = app.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput.model_validate(terms),
                app_terms=AppTermsObject.model_validate(
                    {**ACT1_DEFAULT_APP_TERMS, "app_schema_cid": schema.app_schema_cid}
                ),
            ),
            idempotency_key="move-terms",
        ).term_cid
        dispute = {"in_reply_to": None, "hold_id": HOLD, "amount": "40000000"}
        for node, kind, recipient, purpose, scope, params in (
            (cluster.alex, ActionKind.PUBLISH, "sam", "openstay:discover", "openstay:region_coarse", {}),
            (cluster.alex, ActionKind.QUOTE_OFFER, "sam", "openstay:quote", "openstay:terms_summary", {}),
            (cluster.sam, ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", "openstay:terms_summary", {}),
            (cluster.sam, ActionKind.PAY_HOLD, "alex", "openstay:book", "openstay:terms_summary", {}),
            (cluster.sam, ActionKind.DISPUTE_SUBMIT, "alex", "poc:dispute", "poc:dispute", dispute),
        ):
            done = node.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=f"move-{kind.value.lower()}", action_kind=kind, recipient_authority_id=recipient,
                    purpose=purpose, data_scope=[scope],
                    proposed_params=DraftProposedParams(term_cid=cid, **params), expires_at="200",
                ),
                idempotency_key=f"move-{kind.value.lower()}",
            )
            assert (done.decision, done.stage) == (Decision.ALLOW, Stage.CONFIRMED), (kind, done.reason_codes)
        return cid

    def caller(self, node: Any) -> CallerAuth:
        return CallerAuth(account_id="sam", node_id=node.node_id, app_id="mover", capabilities=["draft"])

    def ask_to_move(self) -> Any:
        engine = self.cluster.sam.engine
        [target] = engine.get_principal(self.caller(self.cluster.sam)).transfer_targets
        return engine.request_bundle_export(
            self.caller(self.cluster.sam),
            BundleExportRequest(target_delegate_key_id=target.delegate_key_id, target_node_id=target.node_id),
            idempotency_key="move",
        )


@pytest.mark.parametrize("delivery", ["arrives", "is lost"])
def test_the_owner_moves_the_account_to_another_client(
    tmp_path: Path, crypto_cluster: SessionCryptoCluster, monkeypatch: pytest.MonkeyPatch, delivery: str
) -> None:
    """CLIENT_REBIND through the real console and ledger. Then the owner replaces the new client's key."""
    old, new = (
        crypto_cluster.spawn_signer_clone(name, tmp_path / name) for name in ("sam-signer", "nomad-signer")
    )
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "cluster", crypto=crypto_cluster, sam_signer_override=old, use_real_ledger=True
    )
    try:
        rig = Moving(cluster, old.keys_dir)
        asked = rig.ask_to_move()
        with monkeypatch.context() as patch:
            if delivery == "is lost":
                patch.setattr(
                    "wwaa_services.owner_console.service.OwnerConsoleService._deliver_to_node", lose_the_answer
                )
            done = cluster.approve_via_owner_console(cluster.sam, asked.approval.approval_request_digest)
            assert done.outcome == ("APPROVED" if delivery == "arrives" else "UNCONFIRMED")
        status = rig.status()
        assert status.policy_state["policy_epoch"] == "2"
        [enrolled] = status.keyset["delegate_key_ids"]
        assert enrolled != rig.stolen.key_id
        assert rig.thief() == ("REJECTED", [ReasonCode.KEY_NOT_IN_KEYSET])
        bundle = cluster.sam.engine.get_bundle(rig.caller(cluster.sam), asked.bundle_id)
        assert bundle.status == "READY" and bundle.bundle_b64

        # The checks of the bundle want validators that sign with 128s. The validators of this test
        # sign with 128f. The second verifier is another process with its own tests.
        checks = "wwaa_services.agent_node.runtime.bundle_checks"
        monkeypatch.setattr(f"{checks}.SigningProfile", SimpleNamespace(PRODUCTION_128S=SigningProfile.TEST_128F))
        monkeypatch.setattr(
            f"{checks}.request_verifier_report", lambda bundle, _: verify_bundle(bundle, cluster.genesis)
        )
        nomad = cluster._build_node(
            account_id="nomad", node_id="nomad-node", runtime_id="nomad", signer=new, demo_hooks=False
        )
        try:
            nomad.engine.request_bundle_import(
                rig.caller(nomad), BundleImportRequest(bundle_b64=bundle.bundle_b64), idempotency_key="import"
            )
            assert nomad.engine.account_id == "sam"

            # The key of the new client can be replaced like that of the first one.
            console = cluster.build_owner_console()
            console._owner_clients["nomad-node"] = nomad.owner_client
            digest = console.request_key_change("sam")
            card = console.fetch_verified_card(digest, expected_owner="sam")
            replaced = console.approve_request(
                approval_request_digest=digest, approval_code=f"APPROVE-{secrets.token_hex(8)}", verified_card=card
            )
            assert replaced.outcome == "APPROVED"
            [last] = rig.status().keyset["delegate_key_ids"]
            assert last not in {enrolled, rig.stolen.key_id}
            assert new.client.get_public("delegate", account_id="sam").key_id == last
        finally:
            nomad.engine.close()
    finally:
        cluster.close()
        for signer in (old, new):
            _stop_proc(signer.proc)


def test_a_move_after_a_key_change_is_refused_before_the_owner_signs(
    tmp_path: Path, crypto_cluster: SessionCryptoCluster
) -> None:
    signer = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "signer")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "cluster", crypto=crypto_cluster, sam_signer_override=signer, use_real_ledger=True
    )
    try:
        rig = Moving(cluster, signer.keys_dir)
        assert rig.change_key().outcome == "APPROVED"
        with pytest.raises(ApiProblemError, match="only before the account's first policy update"):
            rig.ask_to_move()
        assert rig.status().policy_state["policy_epoch"] == "2"
    finally:
        cluster.close()
        _stop_proc(signer.proc)


def test_a_node_that_acts_for_nobody_changes_no_key(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rig.cluster.sam.engine, "_standby", True)
    with pytest.raises(ServiceProblemError, match="acts for no account"):
        rig.cluster.sam.engine.approvals.request_key_change()

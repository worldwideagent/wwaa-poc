"""Round 5 tests: event-feed display twins, Ruling 19, CR-MANDATES-01, CR-SPINE-01, and LedgerOpRequest.evidence.

Committed first with ``xfail(strict=True)`` before implementing the Round 5
changes across ``protocol/wwaa_services/agent_node/`` and ``fake_ledger.py``.
Each test states whether it runs against ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

import copy
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, format_display, format_index, loads_strict, parse_amount, parse_display
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.spine import MemoryClass, RevisionStatus
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_services.agent_node.api_contract import (
    ActionLimitView,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.config import AgentNodeConfig, parse_bind
from wwaa_services.agent_node.runtime import approvals as approvals_mod
from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
from wwaa_services.agent_node.store.schema import ALL_TABLES
from wwaa_services.bootstrap import load as load_genesis
from wwaa_services.ledger_node.contract import (
    LedgerEvidenceItem,
    LedgerOpRequest,
)

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster, SignerHandle
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_DEFAULT_PROTOCOL_TERMS,
    ACT1_PRIMARY_BOND_LIEN_RELEASED,
)


def _sign_real_envelope_with_delegate(
    cluster: NodeTestCluster,
    *,
    signer_handle: SignerHandle,
    account_id: str,
    env_type: str,
    payload: dict[str, Any],
    audience: str,
    purpose: SignPurpose = SignPurpose.WWAP_ENVELOPE,
    operation_id: str | None = None,
    ledger_epoch: int | None = None,
) -> dict[str, Any]:
    """Build a real SLH-DSA-signed ``wwap.envelope`` using a real actor's delegate key."""
    status = cluster.ledger_backend.get_account_status(account_id)
    key_id = status.keyset["delegate_key_ids"][0]
    suite_id = status.keys[key_id]["suite_id"]
    key_doc = loads_strict((signer_handle.keys_dir / "delegate.key").read_bytes(), reject_noncanonical=True)
    sk = bytes.fromhex(key_doc["secret_key"])
    now = cluster.ledger_backend.journal.clock() if ledger_epoch is None else ledger_epoch
    op_id = operation_id or f"r5-env-{secrets.token_hex(8)}"
    ctx = validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": suite_id,
            "execution_domain_digest": status.execution_domain_digest,
            "account_id": account_id,
            "policy_epoch": status.policy_state["policy_epoch"],
            "authority_id": f"delegate-{account_id}",
            "purpose": purpose.value,
            "audience": audience,
            "operation_id": op_id,
            "nonce": secrets.token_bytes(32).hex(),
            "validity_and_fence": {
                "not_before": format_index(now),
                "expires_at": format_index(now + 168),
                "writer_fence": status.active_writer_fence,
            },
            "keyset_commitment": digest_text(record_digest("keyset", status.keyset)),
            "payload_digest": digest_text(record_digest(env_type, payload)),
        },
    )
    sig_bytes = pq_sign(suite_id, sk, dumps(ctx))
    return validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": env_type,
            "payload": payload,
            "att": [
                {
                    "schema": "wwaa-poc/signature.block/1",
                    "alg": suite_id,
                    "key_id": key_id,
                    "sig": sig_bytes.hex(),
                    "ctx": ctx,
                }
            ],
        },
    )


def _setup_open_act1_holds(cluster: NodeTestCluster, *, suffix: str) -> Any:
    """Provision mandates, pin Act 1 terms, publish, quote, accept, and open holds."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r5-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    # Ruling 18 (R11): real ledger settles a hold line by observation only when settle_slot is declared.
    proto["holds"][0]["default_action"] = "settle"
    proto["holds"][0]["settle_slot"] = proto["observation_slots"][0]
    proto["holds"][1]["default_action"] = "release"
    proto["holds"][1]["claim_window_epochs"] = "24"
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r5-terms-{suffix}",
    )
    for node, prop_id, kind, recip, purpose, scope in (
        (cluster.alex, f"r5-pub-{suffix}", ActionKind.PUBLISH, "sam", "openstay:discover", ["openstay:region_coarse"]),
        (cluster.alex, f"r5-quote-{suffix}", ActionKind.QUOTE_OFFER, "sam", "openstay:quote", ["openstay:terms_summary"]),
        (cluster.sam, f"r5-acc-{suffix}", ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", ["openstay:terms_summary"]),
        (cluster.sam, f"r5-pay-{suffix}", ActionKind.PAY_HOLD, "alex", "openstay:book", ["openstay:terms_summary"]),
    ):
        res = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=prop_id,
                action_kind=kind,
                recipient_authority_id=recip,
                purpose=purpose,
                data_scope=scope,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=prop_id,
        )
        assert res.decision is Decision.ALLOW
    return pinned


def test_r5_item1_event_feed_display_twins_on_act1(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. GET /agent/v1/events validates and formats all 9 event display twins."""
    pinned = _setup_open_act1_holds(cluster, suffix="ev-twins")

    # Alex's notice.acceptance event carries max_total_display.
    alex_events = cluster.alex.app_client.get_events(limit=200).events
    acc_ev = next(ev for ev in alex_events if ev.kind == "notice.acceptance")
    assert acc_ev.payload["max_total"] == "500391598"
    assert acc_ev.payload["max_total_display"] == format_display(500_391_598, FIXTURE_ASSET_ID)

    # +72h co-signed OBSERVE -> hold.updated SETTLED with payee_amount/demurrage/rebate display twins.
    cluster.advance_clock(72)
    for node, pid, recip in (
        (cluster.sam, "r5-ev-obs-sam", "alex"),
        (cluster.alex, "r5-ev-obs-alex", "sam"),
    ):
        r = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=pid,
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id=recip,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=pid,
        )
        assert r.decision is Decision.ALLOW

    # +24h (t=96) HOLD_RELEASE -> hold.updated RELEASED + receipt.final display twins.
    cluster.advance_clock(24)
    rel = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-ev-rel",
            action_kind=ActionKind.HOLD_RELEASE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-ev-rel",
    )
    assert rel.decision is Decision.ALLOW
    # Trigger hold sync on Sam so terminal hold.updated and receipt.final events are emitted.
    cluster.sam.app_client.list_holds()

    sam_events = cluster.sam.app_client.get_events(limit=200).events
    settled_ev = next(
        ev for ev in sam_events if ev.kind == "hold.updated" and ev.payload.get("state") == "SETTLED"
    )
    for field in ("principal_amount", "locked_amount", "payee_amount", "demurrage", "rebate"):
        disp = settled_ev.payload[f"{field}_display"]
        raw = parse_amount(settled_ev.payload[field])
        assert disp == format_display(raw, FIXTURE_ASSET_ID)
        assert parse_display(disp, FIXTURE_ASSET_ID) == raw
    assert settled_ev.payload["bond_lien_released"] == ACT1_PRIMARY_BOND_LIEN_RELEASED
    assert settled_ev.payload["bond_lien_released_display"] == format_display(
        parse_amount(ACT1_PRIMARY_BOND_LIEN_RELEASED), FIXTURE_ASSET_ID
    )

    released_ev = next(
        ev for ev in sam_events if ev.kind == "hold.updated" and ev.payload.get("state") == "RELEASED"
    )
    for field in ("principal_amount", "locked_amount", "demurrage", "returned"):
        disp = released_ev.payload[f"{field}_display"]
        raw = parse_amount(released_ev.payload[field])
        assert disp == format_display(raw, FIXTURE_ASSET_ID)
        assert parse_display(disp, FIXTURE_ASSET_ID) == raw
    assert "bond_lien_released" not in released_ev.payload
    assert "bond_lien_released_display" not in released_ev.payload

    receipt_ev = next(ev for ev in sam_events if ev.kind == "receipt.final")
    for field in ("payer_net_cost", "payee_amount"):
        disp = receipt_ev.payload[f"{field}_display"]
        raw = parse_amount(receipt_ev.payload[field])
        assert disp == format_display(raw, FIXTURE_ASSET_ID)
        assert parse_display(disp, FIXTURE_ASSET_ID) == raw


def test_r5_item2g_i_ledger_addressed_envelopes_refused_at_peer_border(
    cluster: NodeTestCluster,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Ledger-addressed terms, vouch.instruction, dispute.case_intent refused with RECIPIENT_NOT_ALLOWED."""
    pinned = _setup_open_act1_holds(cluster, suffix="2gi")
    ledger_issuer = cluster.genesis.ledger_issuer()

    # Verify named expected-audience helper exists on BorderIntake.
    assert hasattr(cluster.alex.engine.border, "_expected_border_audience")
    assert cluster.alex.engine.border._expected_border_audience("obs.statement") == ledger_issuer
    assert cluster.alex.engine.border._expected_border_audience("terms") == "alex"
    assert cluster.alex.engine.border._expected_border_audience("vouch.instruction") == "alex"
    assert cluster.alex.engine.border._expected_border_audience("dispute.case_intent") == "alex"

    # 1. Ledger-addressed `terms` envelope delivered to Alex's border -> RECIPIENT_NOT_ALLOWED.
    sam_signer = crypto_cluster.signers["sam-signer"]
    terms_row = cluster.sam.engine.store.get_pinned_terms(pinned.term_cid)
    assert terms_row is not None
    terms_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=sam_signer,
        account_id="sam",
        env_type="terms",
        payload=dict(terms_row["terms"]),
        audience=ledger_issuer,
    )
    with pytest.raises(ServiceClientError) as exc_terms:
        cluster.alex.border_client.post_consultations(terms_env)
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in exc_terms.value.reason_codes

    # 2. Ledger-addressed `vouch.instruction` delivered to Alex's border -> RECIPIENT_NOT_ALLOWED.
    instr_payload = validate(
        "vouch.instruction",
        {
            "schema": "wwaa-poc/vouch.instruction/1",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "hold_id": "hold-act1-secondary",
            "op": "HOLD_RELEASE",
            "amount": "100000000",
            "basis_digest": pinned.protocol_terms.holds[-1].release_rule_digest,
        },
    )
    instr_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=sam_signer,
        account_id="sam",
        env_type="vouch.instruction",
        payload=instr_payload,
        audience=ledger_issuer,
    )
    with pytest.raises(ServiceClientError) as exc_instr:
        cluster.alex.border_client.post_consultations(instr_env)
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in exc_instr.value.reason_codes

    # 3. Ledger-addressed `dispute.case_intent` delivered to Alex's border -> RECIPIENT_NOT_ALLOWED.
    disp_payload = validate(
        "dispute.case_intent",
        {
            "schema": "wwaa-poc/dispute.case_intent/1",
            "case_id": "case-r5-2gi",
            "term_cid": pinned.term_cid,
            "hold_id": "hold-act1-secondary",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "held_amount": "25000000",
            "alleged_rule": "protocol:breach_v1",
            "claimant_authority_id": "sam",
            "respondent_authority_id": "alex",
            "evidence_digest": pinned.term_cid,
            "opened_at": "1",
        },
    )
    disp_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=sam_signer,
        account_id="sam",
        env_type="dispute.case_intent",
        payload=disp_payload,
        audience=ledger_issuer,
    )
    with pytest.raises(ServiceClientError) as exc_disp:
        cluster.alex.border_client.post_consultations(disp_env)
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in exc_disp.value.reason_codes


def test_r5_item2g_ii_obs_statement_wrong_audience_refused_at_border(
    cluster: NodeTestCluster,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. obs.statement addressed to receiving node or any non-ledger id is refused."""
    pinned = _setup_open_act1_holds(cluster, suffix="2gii")
    slot = pinned.protocol_terms.observation_slots[0]
    stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": slot,
            "observed_at": "1",
            "measurements_digest": pinned.protocol_terms.completion_predicate_digest,
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    sam_signer = crypto_cluster.signers["sam-signer"]

    # Addressed to the receiving node ("alex") -> MUST be refused with RECIPIENT_NOT_ALLOWED!
    env_to_alex = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=sam_signer,
        account_id="sam",
        env_type="obs.statement",
        payload=stmt,
        audience="alex",
    )
    with pytest.raises(ServiceClientError) as exc_alex:
        cluster.alex.border_client.post_consultations(env_to_alex)
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in exc_alex.value.reason_codes

    # Addressed to another non-ledger id ("maya") -> MUST be refused with RECIPIENT_NOT_ALLOWED!
    env_to_maya = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=sam_signer,
        account_id="sam",
        env_type="obs.statement",
        payload=stmt,
        audience="maya",
    )
    with pytest.raises(ServiceClientError) as exc_maya:
        cluster.alex.border_client.post_consultations(env_to_maya)
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in exc_maya.value.reason_codes


def test_r5_item2g_iii_forwarded_obs_statement_to_non_party_refused_no_episode_no_event(
    cluster: NodeTestCluster,
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. obs.statement forwarded to non-party (or quote-only peer) refused with PRINCIPAL_MISMATCH, 0 Episodes, 0 events."""
    pinned = _setup_open_act1_holds(cluster, suffix="2giii")
    cluster.advance_clock(10)

    # Produce a real ledger-addressed obs.statement signed by Sam.
    obs_sam = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-2giii-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-2giii-obs-sam",
    )
    assert obs_sam.decision is Decision.ALLOW
    sam_op = cluster.sam.engine.store.get_operation(obs_sam.operation_id)
    assert sam_op is not None and sam_op["dispatched_envelope"] is not None
    sam_obs_env = sam_op["dispatched_envelope"]

    # 1. Forward Sam's ledger-addressed statement to a non-party node (Maya) -> PRINCIPAL_MISMATCH, 0 Episodes, 0 events.
    maya_signer = crypto_cluster.signers["maya-signer"]
    maya_cfg = AgentNodeConfig(
        runtime_id="maya",
        node_id="maya-node",
        account_id="maya",
        app_id="maya-app",
        genesis_path=crypto_cluster.genesis_128f_path,
        data_dir=tmp_path / "maya_2giii_data",
        signer_sock_dir=maya_signer.socket_dir,
        ledger_url="http://ledger-sequencer:7200",
        console_origin="http://owner.localhost:8088",
        api_bind=parse_bind("127.0.0.1:8191", field_name="api_bind"),
        border_bind=parse_bind("127.0.0.1:7191", field_name="border_bind"),
        hooks_bind=parse_bind("127.0.0.1:9191", field_name="hooks_bind"),
        app_token_file=tmp_path / "maya_2giii_tok" / "app.token",
    )
    maya_engine = AgentNodeEngine(
        config=maya_cfg,
        genesis=cluster.genesis,
        signer_client=maya_signer.client,
        ledger_transport=cluster._ledger_transport,
    )
    try:
        ep_before = len(maya_engine.memory.spine.revisions(spine_class=MemoryClass.EPISODES))
        ev_before = len(maya_engine.store.list_events(after_seq=0, limit=200)[0])
        with pytest.raises(Exception) as exc_maya:
            maya_engine.border.handle_envelope("consultations", sam_obs_env)
        assert ReasonCode.PRINCIPAL_MISMATCH in getattr(exc_maya.value, "reason_codes", [])
        assert len(maya_engine.memory.spine.revisions(spine_class=MemoryClass.EPISODES)) == ep_before
        assert len(maya_engine.store.list_events(after_seq=0, limit=200)[0]) == ev_before

        # 2. Even if Maya has pinned terms AND a commerce.quote from Sam (but is NOT named by pinned terms / known holds),
        #    quote-only evidence MUST NOT qualify Sam as a verified counterparty!
        terms_row = cluster.sam.engine.store.get_pinned_terms(pinned.term_cid)
        assert terms_row is not None
        maya_engine.store.save_pinned_terms(
            term_cid=pinned.term_cid,
            terms=terms_row["terms"],
            protocol_view=terms_row["protocol_view"],
            all_in_total=terms_row["all_in_total"],
            carry_total=terms_row["carry_total"],
            hold_previews=terms_row["hold_previews"],
            signed=True,
            source_account_id="maya",
            epoch=10,
        )
        maya_engine.store.save_quote(
            quote_digest="s512:" + ("aa" * 64),
            term_cid=pinned.term_cid,
            issuer_account_id="sam",
            quote_payload={"term_cid": pinned.term_cid},
            episode_digest="s512:" + ("bb" * 64),
            epoch=10,
        )
        # Re-sign fresh nonce so nonce replay doesn't mask PRINCIPAL_MISMATCH.
        fresh_obs_env = _sign_real_envelope_with_delegate(
            cluster,
            signer_handle=crypto_cluster.signers["sam-signer"],
            account_id="sam",
            env_type="obs.statement",
            payload=dict(sam_obs_env["payload"]),
            audience=cluster.genesis.ledger_issuer(),
        )
        with pytest.raises(Exception) as exc_quote_only:
            maya_engine.border.handle_envelope("consultations", fresh_obs_env)
        assert ReasonCode.PRINCIPAL_MISMATCH in getattr(exc_quote_only.value, "reason_codes", [])
        assert len(maya_engine.memory.spine.revisions(spine_class=MemoryClass.EPISODES)) == ep_before
        assert len(maya_engine.store.list_events(after_seq=0, limit=200)[0]) == ev_before
    finally:
        maya_engine.close()


def test_r5_item2g_iv_second_observe_draft_resigns_same_statement_digest(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Second OBSERVE draft for same (term_cid, slot) at later epoch re-signs exact same statement digest."""
    pinned = _setup_open_act1_holds(cluster, suffix="2giv")
    cluster.advance_clock(72)

    obs1 = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-2giv-obs-1",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-2giv-obs-1",
    )
    assert obs1.decision is Decision.ALLOW
    op1 = cluster.sam.engine.store.get_operation(obs1.operation_id)
    assert op1 is not None and op1["dispatched_envelope"] is not None
    stmt1 = op1["dispatched_envelope"]["payload"]
    digest1 = digest_text(record_digest("obs.statement", stmt1))
    assert stmt1["observed_at"] == "72"

    # Advance logical clock and submit a second OBSERVE draft for the exact same (term_cid, slot).
    cluster.advance_clock(5)
    obs2 = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-2giv-obs-2",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-2giv-obs-2",
    )
    assert obs2.decision is Decision.ALLOW
    op2 = cluster.sam.engine.store.get_operation(obs2.operation_id)
    assert op2 is not None and op2["dispatched_envelope"] is not None
    stmt2 = op2["dispatched_envelope"]["payload"]
    digest2 = digest_text(record_digest("obs.statement", stmt2))

    assert stmt2 == stmt1
    assert stmt2["observed_at"] == "72"
    assert digest2 == digest1


def test_r5_item2g_v_payee_settles_without_payer_border_ack(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Payee records own block on store and settles primary hold even when payer border never acks."""
    pinned = _setup_open_act1_holds(cluster, suffix="2gv")
    cluster.advance_clock(72)

    # Payer sends OBSERVE -> reaches Alex's border.
    obs_sam = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-2gv-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-2gv-obs-sam",
    )
    assert obs_sam.decision is Decision.ALLOW

    # Now make Sam's border completely unreachable from Alex (never acknowledges!).
    class _OfflineTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("payer border offline", request=request)

    cluster.alex.engine.register_peer(
        account_id="sam",
        node_id="sam-node",
        base_url="http://sam-node:7000",
        transport=_OfflineTransport(),
    )
    alex_allows_before = cluster.alex.engine.allow_decision_count
    alex_accepts_before = cluster.alex.engine.signer_accept_count

    obs_alex = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r5-2gv-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r5-2gv-obs-alex",
    )
    # Peer delivery never acknowledged -> OBSERVE op is UNKNOWN, YET primary hold is already SETTLED!
    assert obs_alex.stage is Stage.UNKNOWN
    lh = cluster.ledger_backend.get_ledger_hold("hold-act1-primary")
    assert lh.state == "SETTLED"
    # Zero extra delegate signer calls (1 ALLOW for Alex OBSERVE == 1 signer accept).
    assert cluster.alex.engine.allow_decision_count - alex_allows_before == 1
    assert cluster.alex.engine.signer_accept_count - alex_accepts_before == 1


def test_r5_item2f_item5_fake_ledger_ruling19_guards_and_evidence_idempotency(
    cluster: NodeTestCluster,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Mirrors Ruling 19 guards (no nonce burn on wrong party or lone body; idempotent evidence)."""
    pinned = _setup_open_act1_holds(cluster, suffix="2f5")
    cluster.advance_clock(72)
    slot = pinned.protocol_terms.observation_slots[0]
    ledger_issuer = cluster.genesis.ledger_issuer()

    stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": slot,
            "observed_at": "72",
            "measurements_digest": pinned.protocol_terms.completion_predicate_digest,
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    sam_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=crypto_cluster.signers["sam-signer"],
        account_id="sam",
        env_type="obs.statement",
        payload=stmt,
        audience=ledger_issuer,
    )
    maya_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=crypto_cluster.signers["maya-signer"],
        account_id="maya",
        env_type="obs.statement",
        payload=stmt,
        audience=ledger_issuer,
    )
    alex_env = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=crypto_cluster.signers["alex-signer"],
        account_id="alex",
        env_type="obs.statement",
        payload=stmt,
        audience=ledger_issuer,
    )

    journal_rows_before = len(cluster.ledger_backend.get_ledger_journal(limit=500).entries)
    # Guard (2): Registering a lone statement body succeeds WITHOUT recording its nonce.
    lone_resp = cluster.ledger_backend.submit_ledger_op(
        LedgerOpRequest(operation_id="r5-lone-sam", envelope=sam_env, await_finality=True),
        idempotency_key="r5-lone-sam",
    )
    assert lone_resp.status == "FINAL"
    assert cluster.ledger_backend.get_ledger_hold("hold-act1-primary").state == "OPEN"

    # Guard (1): Pair whose signers are NOT pinned payer & payee (sam + maya) is refused BEFORE any nonce is recorded!
    bad_cosigned = validate(
        "obs.cosigned",
        {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [sam_env["att"][0], maya_env["att"][0]]},
    )
    bad_settle_env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "vouch.instruction",
            "payload": {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": 6,
                "hold_id": "hold-act1-primary",
                "op": "HOLD_SETTLE",
                "amount": "400000000",
                "basis_digest": digest_text(record_digest("obs.cosigned", bad_cosigned)),
            },
            "att": [],
        },
    )
    bad_resp = cluster.ledger_backend.submit_ledger_op(
        LedgerOpRequest(
            operation_id="r5-bad-pair",
            envelope=bad_settle_env,
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=bad_cosigned)],
            await_finality=True,
        ),
        idempotency_key="r5-bad-pair",
    )
    assert bad_resp.status == "REJECTED"
    assert ReasonCode.PRINCIPAL_MISMATCH in bad_resp.reason_codes
    assert cluster.ledger_backend.get_ledger_hold("hold-act1-primary").state == "OPEN"
    assert len(cluster.ledger_backend.get_ledger_journal(limit=500).entries) == journal_rows_before

    # Because neither the lone registration nor the rejected wrong-party pair burned Sam's nonce,
    # the honest (sam + alex) pair submitted as LedgerOpRequest.evidence STILL settles the hold!
    good_cosigned = validate(
        "obs.cosigned",
        {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [sam_env["att"][0], alex_env["att"][0]]},
    )
    good_settle_env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "vouch.instruction",
            "payload": {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": 6,
                "hold_id": "hold-act1-primary",
                "op": "HOLD_SETTLE",
                "amount": "400000000",
                "basis_digest": digest_text(record_digest("obs.cosigned", good_cosigned)),
            },
            "att": [],
        },
    )
    good_resp = cluster.ledger_backend.submit_ledger_op(
        LedgerOpRequest(
            operation_id="r5-good-settle-1",
            envelope=good_settle_env,
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=good_cosigned)],
            await_finality=True,
        ),
        idempotency_key="r5-good-settle-1",
    )
    assert good_resp.status == "FINAL"
    assert cluster.ledger_backend.get_ledger_hold("hold-act1-primary").state == "SETTLED"

    # "The pair is evidence, not a ticket": re-submitting the same registered pair with a new caller op id is idempotent!
    replay_resp = cluster.ledger_backend.submit_ledger_op(
        LedgerOpRequest(
            operation_id="r5-good-settle-2",
            envelope=good_settle_env,
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=good_cosigned)],
            await_finality=True,
        ),
        idempotency_key="r5-good-settle-2",
    )
    assert replay_resp.status == "FINAL"
    assert replay_resp.tx_id == good_resp.tx_id
    # Ledger derived tx_id in its own namespace (independent of caller op id).
    assert good_resp.tx_id is not None
    assert "r5-good-settle-1" not in good_resp.tx_id


def test_r5_item3_build_root_mandate_takes_delegate_key_id_directly(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. approvals.py passes delegate_key_id to build_root_mandate directly (CR-MANDATES-01)."""
    src = Path(approvals_mod.__file__).read_text(encoding="utf-8")
    assert 'mandate_body["delegate_key_id"] =' not in src
    assert "delegate_key_id=delegate_key_id" in src

    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover", "openstay:book"],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="10000000")],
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
        idempotency_key="r5-i3-mandate",
    )
    ack = cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)
    assert ack.outcome == "APPROVED"
    mandate_rows = cluster.sam.engine.store.list_mandates(active_only=True)
    assert len(mandate_rows) == 1
    expected_dk = cluster.genesis.runtime("sam").delegate_key_id
    assert mandate_rows[0]["body"]["delegate_key_id"] == expected_dk


def test_r5_item4_spine_load_genesis_seed_and_provenance(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: none (local genesis load). Seeded procedures enter SpineStore via load_genesis_seed with GENESIS_SEEDED provenance."""
    assert "seeded_procedures" not in ALL_TABLES
    genesis = load_genesis(crypto_cluster.genesis_128f_path)
    maya_signer = crypto_cluster.signers["maya-signer"]
    signed_before = int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"])
    expected_seeded = genesis.seeded_procedures_for_account("maya")
    assert len(expected_seeded) == 1

    cfg = AgentNodeConfig(
        runtime_id="maya",
        node_id="maya-node",
        account_id="maya",
        app_id="maya-app",
        genesis_path=crypto_cluster.genesis_128f_path,
        data_dir=tmp_path / "maya_r5_data",
        signer_sock_dir=maya_signer.socket_dir,
        ledger_url="http://ledger-sequencer:7200",
        console_origin="http://owner.localhost:8088",
        api_bind=parse_bind("127.0.0.1:8192", field_name="api_bind"),
        border_bind=parse_bind("127.0.0.1:7192", field_name="border_bind"),
        hooks_bind=parse_bind("127.0.0.1:9192", field_name="hooks_bind"),
        app_token_file=tmp_path / "maya_r5_tok" / "app.token",
    )
    engine = AgentNodeEngine(config=cfg, genesis=genesis, signer_client=maya_signer.client)
    try:
        # 1. Zero signer calls; no separate seeded_procedures SQLite table; loaded into SpineStore directly!
        assert int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"]) == signed_before
        spine_procs = engine.memory.spine.revisions(spine_class=MemoryClass.PROCEDURES)
        assert len(spine_procs) == 1
        assert spine_procs[0].status is RevisionStatus.GENESIS_SEEDED
        assert spine_procs[0].revision_id == expected_seeded[0].revision_id
        events = engine.memory.spine.events()
        assert len(events) == 1
        assert events[0].body["event_type"] == RevisionStatus.GENESIS_SEEDED.value
        assert events[0].body["genesis_digest"] == genesis.digest_text
        assert events[0].body["seed_index"] == "0"
        assert engine.memory.spine.verify_chain().ok is True

        # 2. Both API memory query and inspector projection surface the genesis-seeded provenance.
        q = engine.memory.query_spine(spine_class="PROCEDURES")
        assert len(q.revisions) == 1
        assert q.revisions[0].revision_digest == expected_seeded[0].revision_id
        assert q.revisions[0].source_label == "genesis:seeded"
        insp = engine.memory.get_inspect_spine(spine_class="PROCEDURES")
        assert len(insp.revisions) == 1
        assert insp.revisions[0].revision_digest == expected_seeded[0].revision_id
        assert insp.revisions[0].source_label == "genesis:seeded"

        # Capture a normal Episode after genesis seeding to verify restart idempotency even after non-genesis events!
        maya_caller = engine.authenticate_app(engine.app_token)
        assert maya_caller is not None
        reg = engine.register_app_schema(
            maya_caller,
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key="r5-maya-schema",
        )
        engine.ingest_episode(
            maya_caller,
            EpisodeIngestRequest(
                object_id="maya-ep-1",
                purpose="protocol:note",
                app_schema_cid=reg.app_schema_cid,
                payload={"ok": True},
            ),
            idempotency_key="r5-maya-ep",
        )
    finally:
        engine.close()

    # 3. Restart on same data_dir is idempotent (does not raise GenesisSeedError even after non-genesis event!).
    engine2 = AgentNodeEngine(config=cfg, genesis=genesis, signer_client=maya_signer.client)
    try:
        assert int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"]) == signed_before
        assert engine2.memory.spine.verify_chain().ok is True
        spine_procs2 = engine2.memory.spine.revisions(spine_class=MemoryClass.PROCEDURES)
        assert len(spine_procs2) == 1
        assert spine_procs2[0].status is RevisionStatus.GENESIS_SEEDED
    finally:
        engine2.close()


def test_r5_item5_cosigned_evidence_settlement_on_inprocess_ledger(
    fresh_real_cluster: NodeTestCluster,
) -> None:
    """Ledger: InProcessLedger. Real-ledger unsigned HOLD_SETTLE + LedgerOpRequest.evidence settles primary hold."""
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="inproc-ev")
    fresh_real_cluster.advance_clock(72)
    alex_signs_before = fresh_real_cluster.alex.delegate_sign_count()
    for node, pid, recip in (
        (fresh_real_cluster.sam, "r5-inproc-obs-sam", "alex"),
        (fresh_real_cluster.alex, "r5-inproc-obs-alex", "sam"),
    ):
        res = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=pid,
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id=recip,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=pid,
        )
        assert res.decision is Decision.ALLOW
    holds = {h.hold_id: h.state for h in fresh_real_cluster.sam.app_client.list_holds().holds}
    assert holds["hold-act1-primary"] == "SETTLED"
    assert holds["hold-act1-secondary"] == "OPEN"
    slot = pinned.protocol_terms.observation_slots[0]
    obs = fresh_real_cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs is not None
    settle_op = fresh_real_cluster.alex.app_client.get_operation(str(obs["statement_digest"])[5:])
    assert settle_op.stage is Stage.CONFIRMED
    assert settle_op.decision is Decision.ALLOW
    assert settle_op.signer_invoked is False
    # Alex signed once for its OBSERVE draft and zero times for HOLD_SETTLE.
    assert fresh_real_cluster.alex.delegate_sign_count() - alex_signs_before == 1

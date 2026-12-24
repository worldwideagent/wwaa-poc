"""Round 14: settlement bond-lien twin, failed hold reads, NLSEC-02, Ruling 23, NLSEC-05.

Each test states whether it runs against ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, format_index, loads_strict
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, Stage, SubState
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_services.agent_node.api_contract import DraftIntentRequest, DraftProposedParams
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerHoldResponse,
    LedgerOpRequest,
)

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_HOLD_PRIMARY_ID, ACT1_PRIMARY_BOND_LIEN_RELEASED

_TERM = "s512:" + ("ab" * 64)


def _act1_primary_hold() -> dict[str, object]:
    return {
        "payee_account_id": "alex",
        "principal_amount": "400000000",
        "carry_amount": "313278",
        "locked_amount": "400313278",
        "opened_epoch": 0,
        "max_hold_epochs": "168",
        "asset_id": FIXTURE_ASSET_ID,
    }


def _ledger_hold(*, state: str, bond_lien_released: str | None = None) -> LedgerHoldResponse:
    return LedgerHoldResponse(
        hold_id="hold-act1-primary",
        term_cid=_TERM,
        payer_account="spendable:sam",
        hold_account="hold:hold-act1-primary",
        asset_id=FIXTURE_ASSET_ID,
        exponent=6,
        principal_amount="400000000",
        carry_amount="313278",
        locked_amount="400313278",
        booked="0",
        ref_epoch="72",
        live_amount="0",
        state=state,  # type: ignore[arg-type]
        max_hold_epochs="168",
        bond_lien_released=bond_lien_released,
    )


def test_r14_bond_lien_released_on_settled_only(cluster: NodeTestCluster) -> None:
    """Ledger: none (figure helper). SETTLED copies the ledger's lien figure or names none; RELEASED omits it."""
    status = cluster.sam.engine.status
    hold = _act1_primary_hold()

    def answer(op_name: str, credits: dict[str, str]) -> None:
        postings = [{"account_ref": "hold:hold-act1-primary", "direction": "DEBIT", "amount": "400313278"}]
        postings += [{"account_ref": ref, "direction": "CREDIT", "amount": amount} for ref, amount in credits.items()]
        row = SimpleNamespace(
            checkpoint_seq="1", transaction={"op": op_name, "postings": postings}, payer_amount=credits["spendable:sam"]
        )
        cluster.sam.engine.ledger.get_ledger_journal = lambda *, op, **_kwargs: SimpleNamespace(  # type: ignore[method-assign]
            entries=[row] if op.value == op_name else [], has_more=False
        )

    answer("HOLD_SETTLE", {"spendable:alex": "400000000", "spendable:sam": "178986"})
    unnamed, _ = status._posted_figures(hold, _ledger_hold(state="SETTLED"))
    assert unnamed == {"payee_amount": "400000000", "rebate": "178986", "demurrage": "134292"}
    named, _ = status._posted_figures(
        hold, _ledger_hold(state="SETTLED", bond_lien_released=ACT1_PRIMARY_BOND_LIEN_RELEASED)
    )
    assert named == {**unnamed, "bond_lien_released": ACT1_PRIMARY_BOND_LIEN_RELEASED}
    answer("HOLD_RELEASE", {"spendable:sam": "400178986"})
    released, _ = status._posted_figures(hold, _ledger_hold(state="RELEASED", bond_lien_released="42"))
    assert released == {"returned": "400178986", "demurrage": "134292"}


def test_r14_list_holds_omits_row_when_ledger_read_fails(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. A failed hold read omits the row; it is not listed as stored OPEN."""
    cluster.sam.engine.store.upsert_known_hold(
        {
            "hold_id": "hold-r14-unread",
            "term_cid": _TERM,
            "payer_account_id": "sam",
            "payee_account_id": "alex",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "principal_amount": "400000000",
            "carry_amount": "313278",
            "locked_amount": "400313278",
            "max_hold_epochs": "168",
            "release_rule_digest": _TERM,
            "opened_epoch": 0,
            "settled_at_epoch": None,
            "state": "OPEN",
            "operation_id": None,
            "last_event_state": "OPEN",
        }
    )
    original = cluster.sam.engine.ledger.get_ledger_hold

    def _raise_503(hold_id: str) -> LedgerHoldResponse:
        del hold_id
        raise LedgerClientError(
            status_code=503,
            code="VERIFICATION_UNAVAILABLE",
            detail="ledger hold read failed",
        )

    def _raise_runtime(hold_id: str) -> LedgerHoldResponse:
        del hold_id
        raise RuntimeError("ledger transport down")

    cluster.sam.engine.ledger.get_ledger_hold = _raise_503  # type: ignore[method-assign]
    try:
        assert cluster.sam.app_client.list_holds().holds == []
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    cluster.sam.engine.ledger.get_ledger_hold = _raise_runtime  # type: ignore[method-assign]
    try:
        assert cluster.sam.app_client.list_holds().holds == []
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    # Once the ledger answers, the same row is listed.
    reported = _ledger_hold(state="OPEN").model_copy(update={"hold_id": "hold-r14-unread"})
    reads = []

    def _report(hold_id: str) -> LedgerHoldResponse:
        assert hold_id == "hold-r14-unread"
        reads.append(hold_id)
        return reported

    cluster.sam.engine.ledger.get_ledger_hold = _report  # type: ignore[method-assign]
    try:
        listed = cluster.sam.app_client.list_holds().holds
        assert reads == ["hold-r14-unread"]
        reported = reported.model_copy(update={"term_cid": "s512:" + "cd" * 64, "state": "SETTLED"})
        assert cluster.sam.app_client.list_holds().holds == []
        row = cluster.sam.engine.store.get_known_hold("hold-r14-unread")
        assert row and row["state"] == "OPEN"
        reported = reported.model_copy(update={"term_cid": _TERM, "hold_id": "different-hold"})
        assert cluster.sam.app_client.list_holds().holds == []
        # Repeated event reads need no ledger lookup for a delivered terminal event.
        cluster.sam.engine.store.upsert_known_hold({**row, "state": "SETTLED", "last_event_state": "SETTLED"})
        reads.clear()
        cluster.sam.engine.status.sync_holds_and_clock()
        assert reads == []
        # A direct list still needs a current response matching the recorded hold.
        assert cluster.sam.app_client.list_holds().holds == []
        assert reads == ["hold-r14-unread"]
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    assert [h.hold_id for h in listed] == ["hold-r14-unread"]
    assert listed[0].state == "OPEN"
    assert listed[0].live_amount == reported.live_amount


def _cosign_checkout(cluster: NodeTestCluster, term_cid: str, suffix: str) -> None:
    for node, recip in ((cluster.sam, "alex"), (cluster.alex, "sam")):
        res = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"r14-obs-{suffix}-{recip}",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id=recip,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=term_cid),
                expires_at="200",
            ),
            idempotency_key=f"r14-obs-{suffix}-{recip}",
        )
        assert res.decision is Decision.ALLOW


def _statement_hex(cluster: NodeTestCluster, term_cid: str, slot: str) -> str:
    obs = cluster.alex.engine.store.get_observation(f"{term_cid}:{slot}")
    assert obs is not None
    digest = str(obs["statement_digest"])
    assert digest.startswith("s512:") and len(digest) == 5 + 128
    return digest[5:]


def _patch_settle_submit(
    cluster: NodeTestCluster,
    replacement: Callable[..., Any],
) -> Callable[..., Any]:
    original = cluster.alex.engine.ledger.submit_ledger_op

    def _wrapped(body: LedgerOpRequest, *, idempotency_key: str) -> Any:
        payload = body.envelope.get("payload") if isinstance(body.envelope, dict) else None
        if isinstance(payload, dict) and payload.get("op") == "HOLD_SETTLE":
            return replacement(body, idempotency_key=idempotency_key)
        return original(body, idempotency_key=idempotency_key)

    cluster.alex.engine.ledger.submit_ledger_op = _wrapped  # type: ignore[method-assign]
    return original


def test_r14_evidence_settlement_id_is_statement_digest(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Evidence settlement ids are the co-signed statement digest, not settle-<hold_id>."""
    pinned = _setup_open_act1_holds(cluster, suffix="nlsec02-id")
    seen: list[tuple[str, str]] = []

    def _record(body: LedgerOpRequest, *, idempotency_key: str) -> Any:
        seen.append((body.operation_id, idempotency_key))
        raise AssertionError("stop before apply")

    original = _patch_settle_submit(cluster, _record)
    try:
        cluster.advance_clock(72)
        _cosign_checkout(cluster, pinned.term_cid, "nlsec02-id")
    finally:
        cluster.alex.engine.ledger.submit_ledger_op = original  # type: ignore[method-assign]
    assert seen, "payee did not submit an evidence settlement"
    op_id, idem = seen[0]
    hex_id = _statement_hex(cluster, pinned.term_cid, pinned.protocol_terms.observation_slots[0])
    assert op_id == hex_id
    assert idem == hex_id
    assert not op_id.startswith("settle-")


def test_r14_settlement_409_while_open_stays_unknown(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. A 409 on an still-open hold is UNKNOWN, not DENIED."""
    pinned = _setup_open_act1_holds(cluster, suffix="nlsec02-409")

    def _conflict(body: LedgerOpRequest, *, idempotency_key: str) -> Any:
        del body, idempotency_key
        raise LedgerClientError(status_code=409, code="IDEMPOTENCY_KEY_REUSED", detail="planted")

    original = _patch_settle_submit(cluster, _conflict)
    try:
        cluster.advance_clock(72)
        _cosign_checkout(cluster, pinned.term_cid, "nlsec02-409")
    finally:
        cluster.alex.engine.ledger.submit_ledger_op = original  # type: ignore[method-assign]
    slot = pinned.protocol_terms.observation_slots[0]
    hex_id = _statement_hex(cluster, pinned.term_cid, slot)
    op = cluster.alex.engine.store.get_operation(hex_id)
    assert op is not None
    assert op["stage"] == Stage.UNKNOWN.value
    assert op["decision"] == Decision.INDETERMINATE.value
    assert op["sub_state"] == SubState.PENDING.value
    assert op["stage"] != Stage.DENIED.value
    obs = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs is not None and obs["settled"] is False
    hold = cluster.alex.engine.ledger.get_ledger_hold(ACT1_HOLD_PRIMARY_ID)
    assert hold.state == "OPEN"


def test_r14_settlement_409_reconciles_settled_hold(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. A 409 whose hold read is SETTLED confirms the settlement instead of denying it."""
    pinned = _setup_open_act1_holds(cluster, suffix="nlsec02-replay")
    cluster.advance_clock(72)
    _cosign_checkout(cluster, pinned.term_cid, "nlsec02-replay")
    slot = pinned.protocol_terms.observation_slots[0]
    obs = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs is not None and obs["settled"] is True
    hex_id = str(obs["statement_digest"])[5:]
    store = cluster.alex.engine.store
    real_get = store.get_operation
    real_consumed = store.is_observation_consumed

    def _hide_get(operation_id: str) -> dict[str, Any] | None:
        del operation_id
        return None

    def _hide_consumed(statement_digest: str) -> bool:
        del statement_digest
        return False

    def _conflict(body: LedgerOpRequest, *, idempotency_key: str) -> Any:
        assert body.operation_id == hex_id
        assert idempotency_key == hex_id
        raise LedgerClientError(status_code=409, code="IDEMPOTENCY_KEY_REUSED", detail="replay")

    store.get_operation = _hide_get  # type: ignore[method-assign]
    store.is_observation_consumed = _hide_consumed  # type: ignore[method-assign]
    original = _patch_settle_submit(cluster, _conflict)
    try:
        cluster.alex.engine.border._maybe_settle_cosigned_observation(
            obs_key=f"{pinned.term_cid}:{slot}",
            term_cid=pinned.term_cid,
            slot=slot,
            statement=obs["statement"],
            statement_digest=str(obs["statement_digest"]),
            sigs=obs["signatures"],
            epoch=int(obs["recorded_epoch"]),
        )
    finally:
        store.get_operation = real_get  # type: ignore[method-assign]
        store.is_observation_consumed = real_consumed  # type: ignore[method-assign]
        cluster.alex.engine.ledger.submit_ledger_op = original  # type: ignore[method-assign]
    op = store.get_operation(hex_id)
    assert op is not None
    assert op["stage"] == Stage.CONFIRMED.value
    assert op["decision"] == Decision.ALLOW.value


def test_r14_payer_hold_release_is_not_drafted(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Ruling 23: the payer does not draft or instruct a HOLD_RELEASE."""
    from wwaa_core.errors import ReasonCode

    pinned = _setup_open_act1_holds(cluster, suffix="r23-payer")
    signs_before = cluster.sam.delegate_sign_count()
    vouch_before = sum(
        1 for _op_id, env_type, _wait in cluster.ledger_backend.recorded_op_requests if env_type == "vouch.instruction"
    )
    denied = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r14-sam-release",
            action_kind=ActionKind.HOLD_RELEASE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r14-sam-release",
    )
    assert denied.decision is Decision.DENY
    assert denied.signer_invoked is False
    assert ReasonCode.UNTYPED_PROPOSAL in denied.reason_codes
    assert cluster.sam.delegate_sign_count() == signs_before
    vouch_after = sum(
        1 for _op_id, env_type, _wait in cluster.ledger_backend.recorded_op_requests if env_type == "vouch.instruction"
    )
    assert vouch_after == vouch_before
    holds = {h.hold_id: h.state for h in cluster.sam.app_client.list_holds().holds}
    assert holds[ACT1_HOLD_PRIMARY_ID] == "OPEN"

    released = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r14-alex-release",
            action_kind=ActionKind.HOLD_RELEASE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r14-alex-release",
    )
    assert released.decision is Decision.ALLOW
    assert released.signer_invoked is True


def _sign_account_envelope(
    cluster: NodeTestCluster,
    *,
    account_id: str,
    env_type: str,
    payload: dict[str, Any],
    operation_id: str,
) -> dict[str, Any]:
    """Sign one ledger envelope with the account's real delegate key."""
    status = cluster.ledger_client.get_account_status(account_id)
    key_id = status.keyset["delegate_key_ids"][0]
    suite_id = status.keys[key_id]["suite_id"]
    key_doc = loads_strict(
        (cluster.crypto.signers[f"{account_id}-signer"].keys_dir / "delegate.key").read_bytes(),
        reject_noncanonical=True,
    )
    now = int(status.observed_epoch)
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
            "purpose": SignPurpose.WWAP_ENVELOPE.value,
            "audience": cluster.genesis.ledger_issuer(),
            "operation_id": operation_id,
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
    sig_bytes = pq_sign(suite_id, bytes.fromhex(key_doc["secret_key"]), dumps(ctx))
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


def test_r14_frozen_slice_remainder_settles_on_cosigned_checkout(
    fresh_real_cluster: NodeTestCluster,
) -> None:
    """Ledger: InProcessLedger. A FROZEN hold settles principal minus the frozen slice on co-signed checkout."""
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="nlsec05")
    fresh_real_cluster.advance_clock(48)
    case_intent = validate(
        "dispute.case_intent",
        {
            "schema": "wwaa-poc/dispute.case_intent/1",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "case_id": "case-r14-slice",
            "term_cid": pinned.term_cid,
            "hold_id": ACT1_HOLD_PRIMARY_ID,
            "held_amount": "50000000",
            "alleged_rule": "poc:rule",
            "claimant_authority_id": "sam",
            "respondent_authority_id": "alex",
            "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"r14-freeze")),
            "opened_at": "48",
        },
    )
    freeze = fresh_real_cluster.ledger_client.submit_ledger_op(
        LedgerOpRequest(
            operation_id="op-r14-freeze",
            envelope=_sign_account_envelope(
                fresh_real_cluster,
                account_id="sam",
                env_type="dispute.case_intent",
                payload=case_intent,
                operation_id="op-r14-freeze",
            ),
            await_finality=True,
            wait_ms=fresh_real_cluster.sam.config.ledger_wait_ms,
        ),
        idempotency_key="op-r14-freeze",
    )
    assert freeze.status == "FINAL", freeze.reason_codes
    listed = {
        h.hold_id: h for h in fresh_real_cluster.alex.app_client.list_holds().holds
    }
    assert listed[ACT1_HOLD_PRIMARY_ID].state == "FROZEN"
    known = fresh_real_cluster.alex.engine.store.get_known_hold(ACT1_HOLD_PRIMARY_ID)
    assert known is not None and known["state"] == "FROZEN"
    fresh_real_cluster.advance_clock(24)
    known_at_checkout = fresh_real_cluster.alex.engine.store.get_known_hold(ACT1_HOLD_PRIMARY_ID)
    assert known_at_checkout is not None and known_at_checkout["state"] == "FROZEN"

    signs_before = fresh_real_cluster.alex.delegate_sign_count()
    _cosign_checkout(fresh_real_cluster, pinned.term_cid, "nlsec05")
    slot = pinned.protocol_terms.observation_slots[0]
    obs = fresh_real_cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs is not None
    settle_op = fresh_real_cluster.alex.engine.store.get_operation(str(obs["statement_digest"])[5:])
    assert settle_op is not None
    assert settle_op["stage"] == Stage.CONFIRMED.value
    assert settle_op["dispatched_envelope"]["payload"]["amount"] == "350000000"
    assert fresh_real_cluster.alex.delegate_sign_count() - signs_before == 1
    ledger_hold = fresh_real_cluster.ledger_client.get_ledger_hold(ACT1_HOLD_PRIMARY_ID)
    assert ledger_hold.state == "FROZEN"
    assert ledger_hold.principal_amount == "50000000"
    assert [s.amount for s in ledger_hold.frozen_slices] == ["50000000"]
    settled_events = [
        ev
        for ev in fresh_real_cluster.sam.app_client.get_events(limit=200).events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "SETTLED"
    ]
    assert settled_events == []

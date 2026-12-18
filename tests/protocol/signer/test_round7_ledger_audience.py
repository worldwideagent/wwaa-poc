"""Round 7 tests: pinned ``ledger_issuer`` in ``run_gated_send_recheck`` and Ruling 19 ``OBSERVE``.

Every test uses real post-quantum signatures (SLH-DSA-128f/128s) and the real
session isolated-signer daemon over Unix sockets.
"""

from __future__ import annotations

import copy
import inspect
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetLedger,
    GateSnapshot,
    ProposedEffect,
    evaluate,
)
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import PolicyWatermark, mandate_digest
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import SignerOp, SignerResult
from wwaa_services.isolated_signer.daemon import server as signer_server
from wwaa_services.isolated_signer.daemon.recheck import run_gated_send_recheck

from .conftest import (
    LEDGER_ISSUER,
    OWNER_A,
    ColdDeviceHandle,
    IsolatedSignerHandle,
)

pytestmark = pytest.mark.crypto


def _evaluate_observe(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
    *,
    audience: str = LEDGER_ISSUER,
    ledger_issuer: str = LEDGER_ISSUER,
    operation_id: str = "op-r7-observe-1",
) -> Any:
    """Run real ``wwaa_core.broker.evaluate`` for OBSERVE ``obs.statement``."""
    stmt = example_for("obs.statement")
    stmt["role"] = "poc:observe"
    stmt = validate("obs.statement", stmt)

    draft = validate(
        "draft_intent",
        {
            "schema": "wwaa-poc/draft_intent/1",
            "proposal_id": f"prop-{operation_id}",
            "action_kind": ActionKind.OBSERVE.value,
            "purpose": "poc:observe",
            "data_scope": ["poc:summary"],
            "recipient_authority_id": "acct-counterparty",
            "proposed_params": {
                "term_cid": None,
                "in_reply_to": None,
                "app_terms": {},
            },
            "expires_at": "180",
            "source_manifest_digest": "s512:" + ("66" * 64),
        },
    )
    snap = GateSnapshot(
        account_state=isolated_signer.genesis.gate_snapshot(OWNER_A),
        ledger_epoch=1,
        watermark=PolicyWatermark(
            observed_epoch=1,
            max_status_age=5,
            checkpoint_digest=isolated_signer.genesis.ledger.genesis_checkpoint_digest,
        ),
        mandate_chain=(cold_device.owner_a_root_mandate,),
        budget_ledger=BudgetLedger(),
        execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
        pinned_terms={},
        operation_id=operation_id,
        audience="acct-counterparty",
        ledger_issuer=ledger_issuer,
    )
    return evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(
            payload_type="obs.statement",
            payload=stmt,
            audience=audience,
        ),
    )


def _public_keys_for_owner_a(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> tuple[str, dict[str, dict[str, Any]]]:
    del_pub = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    assert del_pub.ok and del_pub.key_id is not None and del_pub.public_key is not None
    keys = isolated_signer.genesis.all_keys_for_account(OWNER_A)
    keys[cold_device.cold_root_a_key_id] = dict(cold_device.cold_root_a_record)
    return del_pub.key_id, keys


@pytest.mark.xfail(
    strict=True,
    reason="Round 7 item 1: run_gated_send_recheck and server.py do not pass pinned ledger_issuer yet",
)
def test_round7_recheck_refuses_non_pinned_ledger_issuer_directly(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """run_gated_send_recheck itself enforces pinned ledger_issuer and server.py passes it on every call."""
    # Server call site must forward the pinned genesis ledger issuer to run_gated_send_recheck.
    server_src = inspect.getsource(signer_server.IsolatedSignerDaemon._op_sign)
    assert "ledger_issuer=self.keystore.state.pinned_ledger_issuer" in server_src

    # Build a valid ALLOW evaluation targeting a different ledger id, then run recheck against pinned LEDGER_ISSUER.
    impostor_ledger = "ledger-impostor"
    ev_impostor = _evaluate_observe(
        isolated_signer,
        cold_device,
        audience=impostor_ledger,
        ledger_issuer=impostor_ledger,
        operation_id="op-r7-recheck-impostor",
    )
    assert ev_impostor.decision is Decision.ALLOW
    assert ev_impostor.signed_context is not None
    assert ev_impostor.effect_payload is not None
    assert ev_impostor.action_intent is not None
    assert ev_impostor.authorization is not None

    del_key_id, public_keys = _public_keys_for_owner_a(isolated_signer, cold_device)
    bindings = dict(isolated_signer.genesis.delegate_keys_by_label(OWNER_A))

    # Direct stateless recheck (independent of server.py's own pre-check) MUST refuse impostor audience.
    res_bad, code_bad = run_gated_send_recheck(
        signed_context=ev_impostor.signed_context,
        payload_type="obs.statement",
        payload=ev_impostor.effect_payload,
        action_intent=ev_impostor.action_intent,
        authorization=ev_impostor.authorization,
        mandate_chain=(cold_device.owner_a_root_mandate,),
        public_keys=public_keys,
        cold_root_key_id=cold_device.cold_root_a_key_id,
        signer_delegate_key_id=del_key_id,
        signer_policy_epoch=1,
        delegate_bindings=bindings,
        ledger_issuer=LEDGER_ISSUER,
    )
    assert res_bad is SignerResult.REFUSED
    assert code_bad is ReasonCode.RECIPIENT_NOT_ALLOWED

    # Same recheck with the pinned genesis ledger issuer succeeds.
    ev_good = _evaluate_observe(
        isolated_signer,
        cold_device,
        audience=LEDGER_ISSUER,
        ledger_issuer=LEDGER_ISSUER,
        operation_id="op-r7-recheck-good",
    )
    assert ev_good.decision is Decision.ALLOW
    assert ev_good.signed_context is not None
    assert ev_good.effect_payload is not None
    assert ev_good.action_intent is not None
    assert ev_good.authorization is not None

    res_ok, code_ok = run_gated_send_recheck(
        signed_context=ev_good.signed_context,
        payload_type="obs.statement",
        payload=ev_good.effect_payload,
        action_intent=ev_good.action_intent,
        authorization=ev_good.authorization,
        mandate_chain=(cold_device.owner_a_root_mandate,),
        public_keys=public_keys,
        cold_root_key_id=cold_device.cold_root_a_key_id,
        signer_delegate_key_id=del_key_id,
        signer_policy_epoch=1,
        delegate_bindings=bindings,
        ledger_issuer=LEDGER_ISSUER,
    )
    assert res_ok is SignerResult.SIGNED
    assert code_ok is None


@pytest.mark.xfail(
    strict=True,
    reason="Round 7 item 2 / Ruling 19: OBSERVE obs.statement audience check via run_gated_send_recheck + daemon",
)
def test_round7_ruling19_observe_statement_audience_ledger_vs_counterparty(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Ruling 19: OBSERVE obs.statement addressed to counterparty is refused (RECIPIENT_NOT_ALLOWED); addressed to pinned ledger issuer is signed."""
    client = isolated_signer.client
    del_pub = client.get_public("delegate", account_id=OWNER_A)
    assert del_pub.ok and del_pub.key_id is not None and del_pub.public_key is not None
    del_key_id, public_keys = _public_keys_for_owner_a(isolated_signer, cold_device)
    bindings = dict(isolated_signer.genesis.delegate_keys_by_label(OWNER_A))

    stats_before = client.get_stats("delegate", account_id=OWNER_A)
    assert stats_before.ok and stats_before.stats is not None
    signed_before = stats_before.stats["signed_count"]

    # Build a valid LEDGER-addressed OBSERVE evaluation first.
    ev_ledger = _evaluate_observe(
        isolated_signer,
        cold_device,
        audience=LEDGER_ISSUER,
        ledger_issuer=LEDGER_ISSUER,
        operation_id="op-r7-obs-ledger",
    )
    assert ev_ledger.decision is Decision.ALLOW
    assert ev_ledger.signed_context is not None
    assert ev_ledger.effect_payload is not None
    assert ev_ledger.action_intent is not None
    assert ev_ledger.authorization is not None

    # Construct a counterparty-addressed OBSERVE obs.statement signing request (counterparty == "acct-counterparty").
    bad_ctx = copy.deepcopy(ev_ledger.signed_context)
    bad_ctx["audience"] = "acct-counterparty"
    bad_intent = copy.deepcopy(ev_ledger.action_intent)
    bad_intent["audience"] = "acct-counterparty"
    bad_auth = copy.deepcopy(ev_ledger.authorization)
    bad_auth["action_intent_digest"] = digest_text(record_digest("action_intent", bad_intent))

    # 1. Direct recheck_gated_send wrapper refuses counterparty audience with RECIPIENT_NOT_ALLOWED.
    recheck_res, recheck_code = run_gated_send_recheck(
        signed_context=bad_ctx,
        payload_type="obs.statement",
        payload=ev_ledger.effect_payload,
        action_intent=bad_intent,
        authorization=bad_auth,
        mandate_chain=(cold_device.owner_a_root_mandate,),
        public_keys=public_keys,
        cold_root_key_id=cold_device.cold_root_a_key_id,
        signer_delegate_key_id=del_key_id,
        signer_policy_epoch=1,
        delegate_bindings=bindings,
        ledger_issuer=LEDGER_ISSUER,
    )
    assert recheck_res is SignerResult.REFUSED
    assert recheck_code is ReasonCode.RECIPIENT_NOT_ALLOWED

    # 2. Live isolated_signer daemon refuses counterparty-addressed obs.statement with RECIPIENT_NOT_ALLOWED.
    root_digest = mandate_digest(cold_device.owner_a_root_mandate.body)
    bad_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r7-obs-bad-aud",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": bad_ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [root_digest],
            "approval_digest": None,
            "policy_head_digest": None,
            "action_intent": bad_intent,
            "authorization": bad_auth,
        },
        "payload_type": "obs.statement",
        "payload": ev_ledger.effect_payload,
        "recheck_context": {
            "mandate_chain": [
                {
                    "body": dict(cold_device.owner_a_root_mandate.body),
                    "signature": dict(cold_device.owner_a_root_mandate.signature),
                }
            ],
        },
    }
    res_counterparty = client.call("delegate", bad_req)
    assert res_counterparty.result is SignerResult.REFUSED
    assert res_counterparty.code is ReasonCode.RECIPIENT_NOT_ALLOWED
    assert res_counterparty.signature is None

    stats_mid = client.get_stats("delegate", account_id=OWNER_A)
    assert stats_mid.ok and stats_mid.stats is not None
    assert stats_mid.stats["signed_count"] == signed_before

    # 3. Live isolated_signer daemon signs obs.statement addressed to pinned genesis ledger issuer.
    res_ledger = client.sign_gated_send(ev_ledger, req_id="req-r7-obs-good-aud")
    assert res_ledger.ok and res_ledger.signature is not None
    assert res_ledger.key_id == del_pub.key_id
    assert pq_verify(
        SUITE_SLH_DSA_128F,
        del_pub.public_key,
        dumps(ev_ledger.signed_context),
        res_ledger.signature,
    )

    stats_after = client.get_stats("delegate", account_id=OWNER_A)
    assert stats_after.ok and stats_after.stats is not None
    assert stats_after.stats["signed_count"] == signed_before + 1

"""Shared real-crypto helpers and constants for GATE tests."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetLedger,
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
)
from wwaa_core.canonical import dumps, format_amount, format_hex, parse_amount
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair, sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, HASH_SUITE, digest, digest_text
from wwaa_core.mandates import (
    AccountStateSnapshot,
    PolicyWatermark,
    SignedMandate,
    build_mandate_signed_context,
    build_root_mandate,
    key_id_for_record,
    keyset_commitment,
    make_key_record,
)
from wwaa_core.types import example_for, record_digest, validate

EXECUTION_DOMAIN = "s512:" + f"{101:0128x}"
POLICY_ROOT_E1 = "s512:" + f"{201:0128x}"
POLICY_ROOT_E2 = "s512:" + f"{202:0128x}"
CHECKPOINT_E1 = "s512:" + f"{301:0128x}"
CHECKPOINT_E2 = "s512:" + f"{302:0128x}"
REFUND_RULE = "s512:" + f"{401:0128x}"
CHALLENGE_POLICY = "s512:" + f"{402:0128x}"
STATUS_REF = "s512:" + f"{403:0128x}"
SOURCE_MANIFEST = "s512:" + f"{404:0128x}"
COMPLETION_PRED = "s512:" + f"{405:0128x}"
DISPUTE_POLICY = "s512:" + f"{406:0128x}"
RELEASE_RULE = "s512:" + f"{407:0128x}"
APP_SCHEMA_CID = "s512:" + f"{408:0128x}"
WRITER_FENCE_1 = "s512:" + f"{409:0128x}"
WRITER_FENCE_2 = "s512:" + f"{410:0128x}"
MODULE_BOM_DIGEST = "s512:" + f"{501:0128x}"
MODULE_LICENSE_DIGEST = "s512:" + f"{502:0128x}"
ROYALTY_POLICY_DIGEST = "s512:" + f"{503:0128x}"
CONSENTED_QUOTE_DIGEST = "s512:" + f"{504:0128x}"
DUMMY_BINDING_DIGEST = "s512:" + f"{505:0128x}"
NONCE_1 = "11" * 16
NONCE_2 = "22" * 16


def sign_context_block(
    *,
    ctx: dict[str, Any],
    suite_id: str,
    key_id: str,
    secret_key: bytes,
) -> dict[str, Any]:
    """Sign a validated ``signed.context`` with real SLH-DSA and return a ``signature.block``."""
    validated_ctx = validate("signed.context", ctx)
    sig_bytes = sign(suite_id, secret_key, dumps(validated_ctx))
    return validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": suite_id,
            "key_id": key_id,
            "sig": format_hex(sig_bytes),
            "ctx": validated_ctx,
        },
    )


def make_terms(
    *,
    price: str = "400000000",
    holds: list[dict[str, Any]] | None = None,
    fees: list[dict[str, Any]] | None = None,
    rights_dependencies: list[dict[str, Any]] | None = None,
    app_body: dict[str, Any] | None = None,
    app_schema_cid: str = APP_SCHEMA_CID,
    observation_slots: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """Build a validated ``terms`` record and return ``(terms, term_cid)``."""
    resolved_holds = (
        [
            {
                "hold_id": "hold-primary",
                "amount": "400000000",
                "release_rule_digest": RELEASE_RULE,
                "max_hold_epochs": "168",
            },
            {
                "hold_id": "hold-secondary",
                "amount": "100000000",
                "release_rule_digest": RELEASE_RULE,
                "max_hold_epochs": "168",
                "claim_window_epochs": "24",
            },
        ]
        if holds is None
        else holds
    )
    resolved_fees = [] if fees is None else fees
    resolved_rights = [] if rights_dependencies is None else rights_dependencies
    terms = validate(
        "terms",
        {
            "schema": "wwaa-poc/terms/1",
            "hash_suite": HASH_SUITE,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": price,
            "fees": resolved_fees,
            "holds": resolved_holds,
            "completion_predicate_digest": COMPLETION_PRED,
            "dispute_policy_digest": DISPUTE_POLICY,
            "rights_dependencies": resolved_rights,
            "observation_slots": ["poc:slot-1", "poc:slot-2"]
            if observation_slots is None
            else observation_slots,
            "bond_ref": None,
            "app_terms": {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": app_schema_cid,
                "body": {"item": "alpha", "note": "opaque"} if app_body is None else app_body,
            },
        },
    )
    term_cid = digest_text(record_digest("terms", terms))
    return terms, term_cid


def make_draft(
    *,
    proposal_id: str = "prop-1",
    action_kind: str = ActionKind.PAY_HOLD.value,
    purpose: str = "poc:commerce",
    data_scope: list[str] | None = None,
    recipient_authority_id: str = "acct-provider",
    term_cid: str | None = None,
    in_reply_to: str | None = None,
    app_terms: dict[str, Any] | None = None,
    expires_at: str = "400",
    source_manifest_digest: str = SOURCE_MANIFEST,
    extra_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a validated ``draft_intent`` record."""
    params: dict[str, Any] = {
        "term_cid": term_cid,
        "in_reply_to": in_reply_to,
        "app_terms": copy.deepcopy(app_terms) if app_terms is not None else None,
    }
    if extra_params:
        params.update(extra_params)
    return validate(
        "draft_intent",
        {
            "schema": "wwaa-poc/draft_intent/1",
            "proposal_id": proposal_id,
            "action_kind": action_kind,
            "purpose": purpose,
            "data_scope": ["poc:summary"] if data_scope is None else data_scope,
            "recipient_authority_id": recipient_authority_id,
            "proposed_params": params,
            "expires_at": expires_at,
            "source_manifest_digest": source_manifest_digest,
        },
    )


def make_effect_for_draft(
    draft: dict[str, Any],
    *,
    terms: dict[str, Any] | None = None,
    carry_amount: int = 0,
    ledger_issuer: str = "ledger",
    principal_id: str = "acct-owner",
    transfer_amount: int = 100_000_000,
    hold_id: str | None = None,
    quote_digest: str = CONSENTED_QUOTE_DIGEST,
) -> ProposedEffect | None:
    """Build a valid ``ProposedEffect`` matching ``draft`` and ``terms``."""
    kind = ActionKind(draft["action_kind"])
    recipient = draft["recipient_authority_id"]
    term_cid = draft["proposed_params"].get("term_cid")

    if kind is ActionKind.PAY_HOLD:
        assert terms is not None
        return ProposedEffect(payload_type="terms", payload=terms, audience=ledger_issuer)

    if kind is ActionKind.DISCOVER:
        payload = validate(
            "route.interest",
            {
                "schema": "wwaa-poc/route.interest/1",
                "topic_prefix": "offer",
                "coarse_scope": draft["purpose"],
                "max_results": "10",
            },
        )
        return ProposedEffect(payload_type="route.interest", payload=payload, audience=recipient)

    if kind is ActionKind.PUBLISH:
        payload = validate(
            "route.advert",
            {
                "schema": "wwaa-poc/route.advert/1",
                "revision": "1",
                "topic": "offer-1",
                "coarse_scope": draft["purpose"],
                "availability_hint": "open",
                "app_synopsis": {"term_cid": term_cid} if term_cid else {"marker": "poc"},
            },
        )
        return ProposedEffect(payload_type="route.advert", payload=payload, audience=recipient)

    if kind is ActionKind.QUOTE_OFFER:
        assert terms is not None and term_cid is not None
        base = (
            sum(parse_amount(h["amount"]) for h in terms["holds"])
            if terms["holds"]
            else parse_amount(terms["price"])
        )
        payload = validate(
            "commerce.quote",
            {
                "schema": "wwaa-poc/commerce.quote/1",
                "asset_id": terms["asset_id"],
                "exponent": terms["exponent"],
                "lines": [{"line_id": "line-0", "label": draft["purpose"], "amount": format_amount(base)}],
                "total": format_amount(base),
                "amount_breakdown_digest": term_cid,
                "term_cid": term_cid,
                "reservation_ref": None,
                "expires_at": draft["expires_at"],
            },
        )
        return ProposedEffect(payload_type="commerce.quote", payload=payload, audience=recipient)

    if kind is ActionKind.QUOTE_ACCEPT:
        assert terms is not None
        base = (
            sum(parse_amount(h["amount"]) for h in terms["holds"])
            if terms["holds"]
            else parse_amount(terms["price"])
        )
        payload = validate(
            "commerce.acceptance",
            {
                "schema": "wwaa-poc/commerce.acceptance/1",
                "asset_id": terms["asset_id"],
                "exponent": terms["exponent"],
                "action_intent_digest": DUMMY_BINDING_DIGEST,
                "authorization_digest": DUMMY_BINDING_DIGEST,
                "dispatch_envelope_digest": DUMMY_BINDING_DIGEST,
                "quote_digest": quote_digest,
                "max_total": format_amount(base + carry_amount),
            },
        )
        return ProposedEffect(payload_type="commerce.acceptance", payload=payload, audience=recipient)

    if kind is ActionKind.HOLD_RELEASE:
        assert terms is not None and terms["holds"]
        chosen_id = hold_id or draft["proposed_params"].get("hold_id") or terms["holds"][0]["hold_id"]
        line = next(h for h in terms["holds"] if h["hold_id"] == chosen_id)
        payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": terms["asset_id"],
                "exponent": terms["exponent"],
                "hold_id": line["hold_id"],
                "op": "HOLD_RELEASE",
                "amount": line["amount"],
                "basis_digest": line["release_rule_digest"],
            },
        )
        return ProposedEffect(payload_type="vouch.instruction", payload=payload, audience=ledger_issuer)

    if kind is ActionKind.CONSULT_EXECUTE:
        assert terms is not None
        if terms["rights_dependencies"]:
            dep = terms["rights_dependencies"][0]
            payload = validate(
                "rights.use_receipt",
                {
                    "schema": "wwaa-poc/rights.use_receipt/1",
                    "utilization_event_digest": EXECUTION_DOMAIN,
                    "usage_policy_digest": dep["license_digest"],
                    "result_digest": COMPLETION_PRED,
                    "bom_revision_digest": dep["bom_revision_digest"],
                    "royalty_policy_digest": dep["royalty_policy_digest"],
                    "quantity": "1",
                },
            )
            return ProposedEffect(payload_type="rights.use_receipt", payload=payload, audience=recipient)
        payload = validate(
            "completion.attestation",
            {
                "schema": "wwaa-poc/completion.attestation/1",
                "predicate_digest": terms["completion_predicate_digest"],
                "inputs_digest": EXECUTION_DOMAIN,
                "procedure_digest": None,
                "result": "SATISFIED",
                "authority_id": principal_id,
            },
        )
        return ProposedEffect(payload_type="completion.attestation", payload=payload, audience=recipient)

    if kind is ActionKind.OBSERVE:
        slot = (
            terms["observation_slots"][0]
            if terms is not None and terms.get("observation_slots")
            else "poc:slot-1"
        )
        payload = validate(
            "obs.statement",
            {
                "schema": "wwaa-poc/obs.statement/1",
                "subject_ref": term_cid or EXECUTION_DOMAIN,
                "role": draft["purpose"],
                "kind": slot,
                "observed_at": "10",
                "measurements_digest": COMPLETION_PRED,
                "previous_digest": None,
                "observation_slot": slot,
            },
        )
        return ProposedEffect(payload_type="obs.statement", payload=payload, audience=ledger_issuer)

    if kind is ActionKind.DISPUTE_SUBMIT:
        assert terms is not None and term_cid is not None and terms["holds"]
        chosen_id = hold_id or draft["proposed_params"].get("hold_id") or terms["holds"][0]["hold_id"]
        line = next(h for h in terms["holds"] if h["hold_id"] == chosen_id)
        payload = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-1",
                "term_cid": term_cid,
                "hold_id": line["hold_id"],
                "held_amount": draft["proposed_params"].get("amount") or line["amount"],
                "alleged_rule": "poc:breach",
                "claimant_authority_id": principal_id,
                "respondent_authority_id": recipient,
                "asset_id": terms["asset_id"],
                "exponent": terms["exponent"],
                "evidence_digest": draft["proposed_params"].get("evidence_digest") or EXECUTION_DOMAIN,
                "opened_at": "10",
            },
        )
        return ProposedEffect(payload_type="dispute.case_intent", payload=payload, audience=ledger_issuer)

    if kind is ActionKind.TRANSFER:
        amt = draft["proposed_params"].get("amount") or format_amount(transfer_amount)
        payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "transfer-1",
                "op": "HOLD_SETTLE",
                "amount": amt,
                "basis_digest": EXECUTION_DOMAIN,
            },
        )
        return ProposedEffect(payload_type="vouch.instruction", payload=payload, audience=ledger_issuer)

    if kind is ActionKind.DELIVER_SEALED:
        assert term_cid is not None
        base_rel = example_for("access.release")
        base_rel["order_ref"] = term_cid
        base_rel["sender_authority_id"] = principal_id
        base_rel["recipient_authority_id"] = recipient
        base_rel["valid_interval"] = {"not_before": "0", "expires_at": draft["expires_at"]}
        payload = validate("access.release", base_rel)
        return ProposedEffect(payload_type="access.release", payload=payload, audience=recipient)

    if kind is ActionKind.ATTEST:
        payload = validate(
            "completion.attestation",
            {
                "schema": "wwaa-poc/completion.attestation/1",
                "predicate_digest": terms["completion_predicate_digest"] if terms else COMPLETION_PRED,
                "inputs_digest": EXECUTION_DOMAIN,
                "procedure_digest": None,
                "result": "SATISFIED",
                "authority_id": principal_id,
            },
        )
        return ProposedEffect(payload_type="completion.attestation", payload=payload, audience=ledger_issuer)

    return None


@dataclass(frozen=True)
class GateKeyRing:
    """Session-scoped real SLH-DSA key pairs and derived records."""

    cold_kp: KeyPair
    cold_record: dict[str, Any]
    cold_key_id: str

    other_cold_kp: KeyPair
    other_cold_record: dict[str, Any]
    other_cold_key_id: str

    delegate_kp: KeyPair
    delegate_record: dict[str, Any]
    delegate_key_id: str

    leaked_kp: KeyPair
    leaked_record: dict[str, Any]
    leaked_key_id: str

    sub_kp: KeyPair
    sub_record: dict[str, Any]
    sub_key_id: str

    cleaner_kp: KeyPair
    cleaner_record: dict[str, Any]
    cleaner_key_id: str

    keyset_e1: dict[str, Any]
    keyset_e1_commitment: str
    policy_state_e1: dict[str, Any]
    account_state_e1: AccountStateSnapshot

    keyset_e2: dict[str, Any]
    keyset_e2_commitment: str
    policy_state_e2: dict[str, Any]
    account_state_e2: AccountStateSnapshot

    root_mandate_standard: SignedMandate
    root_mandate_cleaner: SignedMandate
    root_mandate_rights: SignedMandate
    root_mandate_epoch2_high_clock: SignedMandate
    root_mandate_body_action_cap: SignedMandate
    root_mandate_small_zero_val: SignedMandate
    root_mandate_hex_delegate: SignedMandate

    def __repr__(self) -> str:
        return f"<GateKeyRing cold={self.cold_key_id[:16]}>"


def build_keyring() -> GateKeyRing:
    """Generate real SLH-DSA-128s/128f keys and sign reusable session root mandates."""
    cold_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
    cold_rec = make_key_record(SUITE_SLH_DSA_128S, cold_kp.public_key)
    cold_id = key_id_for_record(cold_rec)

    other_cold_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
    other_cold_rec = make_key_record(SUITE_SLH_DSA_128S, other_cold_kp.public_key)
    other_cold_id = key_id_for_record(other_cold_rec)

    delegate_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    delegate_rec = make_key_record(SUITE_SLH_DSA_128F, delegate_kp.public_key)
    delegate_id = key_id_for_record(delegate_rec)

    leaked_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    leaked_rec = make_key_record(SUITE_SLH_DSA_128F, leaked_kp.public_key)
    leaked_id = key_id_for_record(leaked_rec)

    sub_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    sub_rec = make_key_record(SUITE_SLH_DSA_128F, sub_kp.public_key)
    sub_id = key_id_for_record(sub_rec)

    cleaner_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    cleaner_rec = make_key_record(SUITE_SLH_DSA_128F, cleaner_kp.public_key)
    cleaner_id = key_id_for_record(cleaner_rec)

    all_keys = {
        cold_id: cold_rec,
        other_cold_id: other_cold_rec,
        delegate_id: delegate_rec,
        leaked_id: leaked_rec,
        sub_id: sub_rec,
        cleaner_id: cleaner_rec,
    }
    bindings = {
        "delegate-main": delegate_id,
        "delegate-leaked": leaked_id,
        "delegate-sub": sub_id,
        "delegate-cleaner": cleaner_id,
    }

    keyset_e1 = validate(
        "keyset",
        {
            "schema": "wwaa-poc/keyset/1",
            "account_id": "acct-owner",
            "policy_epoch": "1",
            "delegate_key_ids": [delegate_id, leaked_id, sub_id, cleaner_id],
            "adjudicator_key_ids": [],
            "kem_key_id": None,
            "cold_root_key_id": cold_id,
        },
    )
    ks_e1_commit = keyset_commitment(keyset_e1)
    policy_state_e1 = validate(
        "account.policy_state",
        {
            "schema": "wwaa-poc/account.policy_state/1",
            "account_id": "acct-owner",
            "policy_epoch": "1",
            "keyset_commitment": ks_e1_commit,
            "active_policy_root": POLICY_ROOT_E1,
            "predecessor_update_digest": None,
            "checkpoint_digest": CHECKPOINT_E1,
        },
    )
    account_state_e1 = AccountStateSnapshot(
        policy_state=policy_state_e1,
        keyset=keyset_e1,
        keys=all_keys,
        delegate_bindings=bindings,
        active_writer_fence=WRITER_FENCE_1,
    )

    keyset_e2 = validate(
        "keyset",
        {
            "schema": "wwaa-poc/keyset/1",
            "account_id": "acct-owner",
            "policy_epoch": "2",
            "delegate_key_ids": [delegate_id, sub_id],
            "adjudicator_key_ids": [],
            "kem_key_id": None,
            "cold_root_key_id": cold_id,
        },
    )
    ks_e2_commit = keyset_commitment(keyset_e2)
    policy_state_e2 = validate(
        "account.policy_state",
        {
            "schema": "wwaa-poc/account.policy_state/1",
            "account_id": "acct-owner",
            "policy_epoch": "2",
            "keyset_commitment": ks_e2_commit,
            "active_policy_root": POLICY_ROOT_E2,
            "predecessor_update_digest": digest_text(digest("wwaa-poc/v1/auth.policy_update", b"e1")),
            "checkpoint_digest": CHECKPOINT_E2,
        },
    )
    account_state_e2 = AccountStateSnapshot(
        policy_state=policy_state_e2,
        keyset=keyset_e2,
        keys=all_keys,
        delegate_bindings=bindings,
        active_writer_fence=WRITER_FENCE_2,
    )

    def _sign_root(
        body: dict[str, Any],
        *,
        kp: KeyPair,
        kid: str,
        op_id: str,
        epoch: str = "1",
        ks_commit: str = ks_e1_commit,
        not_before: str = "0",
    ) -> SignedMandate:
        ctx = build_mandate_signed_context(
            body,
            execution_domain_digest=EXECUTION_DOMAIN,
            policy_epoch=epoch,
            authority_id=body["principal_id"],
            operation_id=op_id,
            nonce=NONCE_1,
            not_before=not_before,
            expires_at=body["expires_at"],
            keyset_commitment_digest=ks_commit,
        )
        sig = sign_context_block(
            ctx=ctx,
            suite_id=SUITE_SLH_DSA_128S,
            key_id=kid,
            secret_key=kp.secret_key,
        )
        return SignedMandate(body=body, signature=sig)

    std_body = build_root_mandate(
        mandate_id="mandate-std-1",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[
            ActionKind.DISCOVER,
            ActionKind.QUOTE_ACCEPT,
            ActionKind.PAY_HOLD,
            ActionKind.OBSERVE,
        ],
        recipient_rules=["acct-provider", "acct-provider-2"],
        purpose_rules=["poc:commerce", "poc:observe", "poc:consult"],
        data_scope=["poc:summary", "poc:detail"],
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        budget_authority_id="budget-auth-1",
        expires_at=500,
        issuer_key_id=cold_id,
        depth_remaining=2,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
        tool_bindings=["tool:quote", "tool:observe"],
        challenge_policy=CHALLENGE_POLICY,
        status_reference=STATUS_REF,
    )
    root_std = _sign_root(std_body, kp=cold_kp, kid=cold_id, op_id="op-root-std")

    cleaner_body = build_root_mandate(
        mandate_id="mandate-cleaner-1",
        principal_id="acct-owner",
        delegate_id="delegate-cleaner",
        audience="aud:schedule",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[ActionKind.OBSERVE, ActionKind.DISCOVER],
        recipient_rules=["acct-provider"],
        purpose_rules=["openstay:cleaning_schedule"],
        data_scope=["openstay:calendar_cleaning"],
        per_asset_limits={FIXTURE_ASSET_ID: 25_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-cleaner-1",
        expires_at=300,
        issuer_key_id=cold_id,
        depth_remaining=0,
        window_epochs=48,
        refund_rule_digest=REFUND_RULE,
        status_reference=STATUS_REF,
    )
    root_cleaner = _sign_root(cleaner_body, kp=cold_kp, kid=cold_id, op_id="op-root-cleaner")

    rights_body = build_root_mandate(
        mandate_id="mandate-rights-1",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[
            ActionKind.DISCOVER,
            ActionKind.QUOTE_ACCEPT,
            ActionKind.PAY_HOLD,
            ActionKind.CONSULT_EXECUTE,
            ActionKind.OBSERVE,
            ActionKind.AI_TRAINING,
            ActionKind.REDISTRIBUTE,
        ],
        recipient_rules=["acct-provider", "acct-publisher"],
        purpose_rules=["poc:commerce", "poc:consult", "poc:train", "poc:redistribute"],
        data_scope=["poc:summary", "poc:module"],
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 15_000_000},
        budget_authority_id="budget-rights-1",
        expires_at=500,
        issuer_key_id=cold_id,
        depth_remaining=1,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
        allow_ai_training=True,
        allow_redistribution=True,
    )
    root_rights = _sign_root(rights_body, kp=cold_kp, kid=cold_id, op_id="op-root-rights")

    # Epoch-2 root mandate with widely divergent ledger clock (not_before=900, expires_at=1500, policy_epoch=2)
    e2_high_clock_body = build_root_mandate(
        mandate_id="mandate-e2-clock-1000",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E2,
        allowed_actions=[
            ActionKind.DISCOVER,
            ActionKind.QUOTE_ACCEPT,
            ActionKind.PAY_HOLD,
            ActionKind.OBSERVE,
        ],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce", "poc:observe"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        budget_authority_id="budget-e2-clock",
        expires_at=1500,
        issuer_key_id=cold_id,
        depth_remaining=2,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
    )
    root_e2_high_clock = _sign_root(
        e2_high_clock_body,
        kp=cold_kp,
        kid=cold_id,
        op_id="op-root-e2-clock",
        epoch="2",
        ks_commit=ks_e2_commit,
        not_before="900",
    )

    # Root mandate with signed body per_action_limits (Finding 18)
    body_act_cap = build_root_mandate(
        mandate_id="mandate-body-action-cap",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        per_action_limits={(ActionKind.PAY_HOLD, FIXTURE_ASSET_ID): 100_000_000},
        budget_authority_id="budget-act-cap-1",
        expires_at=500,
        issuer_key_id=cold_id,
        depth_remaining=2,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
    )
    root_body_action_cap = _sign_root(body_act_cap, kp=cold_kp, kid=cold_id, op_id="op-root-act-cap")

    # Small-cap root mandate covering zero-value actions & PAY_HOLD (Finding 21)
    small_zero_val_body = build_root_mandate(
        mandate_id="mandate-small-zero-val",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[
            ActionKind.QUOTE_ACCEPT,
            ActionKind.HOLD_RELEASE,
            ActionKind.DISPUTE_SUBMIT,
            ActionKind.PAY_HOLD,
        ],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 150_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-small-1",
        expires_at=500,
        issuer_key_id=cold_id,
        depth_remaining=1,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
    )
    root_small_zero_val = _sign_root(
        small_zero_val_body, kp=cold_kp, kid=cold_id, op_id="op-root-small-zv"
    )

    # Root mandate whose delegate_id is the 128-hex digest of delegate_key_id (direct key binding)
    hex_delegate_body = build_root_mandate(
        mandate_id="mandate-hex-delegate-1",
        principal_id="acct-owner",
        delegate_id=delegate_id.removeprefix("s512:"),
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[
            ActionKind.DISCOVER,
            ActionKind.QUOTE_ACCEPT,
            ActionKind.PAY_HOLD,
            ActionKind.HOLD_RELEASE,
            ActionKind.OBSERVE,
            ActionKind.TRANSFER,
        ],
        recipient_rules=["acct-provider", "acct-provider-2"],
        purpose_rules=["poc:commerce", "poc:observe"],
        data_scope=["poc:summary", "poc:detail"],
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        per_action_limits={(ActionKind.TRANSFER, FIXTURE_ASSET_ID): 200_000_000},
        budget_authority_id="budget-hex-1",
        expires_at=500,
        issuer_key_id=cold_id,
        depth_remaining=2,
        window_epochs=168,
        refund_rule_digest=REFUND_RULE,
    )
    root_hex_delegate = _sign_root(hex_delegate_body, kp=cold_kp, kid=cold_id, op_id="op-root-hex")

    return GateKeyRing(
        cold_kp=cold_kp,
        cold_record=cold_rec,
        cold_key_id=cold_id,
        other_cold_kp=other_cold_kp,
        other_cold_record=other_cold_rec,
        other_cold_key_id=other_cold_id,
        delegate_kp=delegate_kp,
        delegate_record=delegate_rec,
        delegate_key_id=delegate_id,
        leaked_kp=leaked_kp,
        leaked_record=leaked_rec,
        leaked_key_id=leaked_id,
        sub_kp=sub_kp,
        sub_record=sub_rec,
        sub_key_id=sub_id,
        cleaner_kp=cleaner_kp,
        cleaner_record=cleaner_rec,
        cleaner_key_id=cleaner_id,
        keyset_e1=keyset_e1,
        keyset_e1_commitment=ks_e1_commit,
        policy_state_e1=policy_state_e1,
        account_state_e1=account_state_e1,
        keyset_e2=keyset_e2,
        keyset_e2_commitment=ks_e2_commit,
        policy_state_e2=policy_state_e2,
        account_state_e2=account_state_e2,
        root_mandate_standard=root_std,
        root_mandate_cleaner=root_cleaner,
        root_mandate_rights=root_rights,
        root_mandate_epoch2_high_clock=root_e2_high_clock,
        root_mandate_body_action_cap=root_body_action_cap,
        root_mandate_small_zero_val=root_small_zero_val,
        root_mandate_hex_delegate=root_hex_delegate,
    )


def make_snapshot(
    keyring: GateKeyRing,
    *,
    current_epoch: int = 10,
    watermark: PolicyWatermark | None = None,
    use_default_watermark: bool = True,
    account_state: AccountStateSnapshot | None = None,
    use_default_account_state: bool = True,
    mandate_chain: tuple[SignedMandate, ...] | None = None,
    budget_ledger: BudgetLedger | None = None,
    pinned_terms: dict[str, PinnedTermsEntry] | None = None,
    audience: str = "aud:market",
    node_writer_fence: str | None = WRITER_FENCE_1,
    proposed_effect: ProposedEffect | None = None,
    **kwargs: Any,
) -> GateSnapshot:
    """Build a valid default ``GateSnapshot`` that tests can selectively perturb."""
    resolved_account = (
        keyring.account_state_e1 if (account_state is None and use_default_account_state) else account_state
    )
    resolved_wm = (
        PolicyWatermark(
            observed_epoch=current_epoch,
            max_status_age=5,
            checkpoint_digest=(
                resolved_account.policy_state["checkpoint_digest"]
                if resolved_account is not None
                else CHECKPOINT_E1
            ),
        )
        if (watermark is None and use_default_watermark)
        else watermark
    )
    resolved_chain = (
        (keyring.root_mandate_standard,) if mandate_chain is None else mandate_chain
    )
    return GateSnapshot(
        account_state=resolved_account,
        current_epoch=current_epoch,
        watermark=resolved_wm,
        mandate_chain=resolved_chain,
        budget_ledger=budget_ledger or BudgetLedger.empty(),
        execution_domain_digest=EXECUTION_DOMAIN,
        pinned_terms={} if pinned_terms is None else pinned_terms,
        audience=audience,
        node_writer_fence=node_writer_fence,
        proposed_effect=proposed_effect,
        **kwargs,
    )

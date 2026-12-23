"""Deterministic broker gate: ``evaluate(draft, snapshot, *, proposed_effect=None) -> GateEvaluation``.

Pure and deterministic:
- Zero I/O, zero wall-clock reads (time is ``snapshot.ledger_epoch``), zero
  secret key material, zero randomness.
- Fixed, documented check order (``CHECK_ORDER``); every failed check
  contributes its reason code so callers receive a complete diagnostic trace.
- Malformed input returns ``DENY`` (``UNTYPED_PROPOSAL``). Missing or stale
  evidence returns ``INDETERMINATE`` (``STALE`` / ``PENDING`` / ``NEEDS_APPROVAL``).
  Any unexpected exception fails closed.
- Ruling 14 ("What is signed is what the gate decided"): the outbound wire
  record is fixed before evaluation and verified field-by-field (or byte-for-byte
  when deterministic) through the closed ``EFFECT_SPECS`` table. On ``ALLOW``
  only, returns everything the isolated signer needs: canonical ``signed.context``
  bytes (purpose ``WWAP_ENVELOPE``, real recipient audience, ``payload_digest``
  equal to the outbound record's digest, ``mandate_digest`` equal to the leaf
  mandate), canonical outbound record bytes, ``action_intent`` binding
  ``effect_payload_type`` and ``effect_payload_digest``, ``authorization``, the
  verified mandate chain, and (for value-carrying actions only) the
  ``BudgetReservation``. Purpose ``DISPATCH`` is retired and never produced.

Spec alignment and PoC departures:
- Three-way outcome (``ALLOW | DENY | INDETERMINATE``) follows WWAA v5.3
  RGT-012 (p.110); both non-ALLOW outcomes stop execution (p.107).
- Gate flow follows the broker outline on p.555, Appendix D.4, and Ruling 14.
- Opaque ``app_terms`` isolation follows CLI-015 (p.369) and Boundary Rule 6:
  this module never reads or branches on keys inside ``app_terms.body``.
- Stale watermark returning ``INDETERMINATE (STALE)`` follows spec p.111 and
  CRY-034 (p.449), never inferring revocation from stale state.
- Sub-agent mandate chains and owner-scoped policy epochs are PoC extensions
  (Appendix D.5, D.7).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker._pending_contract import (
    PinnedTermsEntry,
    RightsGrant,
    action_intent_digest_with_effect,
    validate_action_intent_with_effect,
    validate_signed_context_with_mandate,
)
from wwaa_core.broker.budget import (
    BudgetKey,
    BudgetLedger,
    BudgetReservation,
    is_term_funded,
    remaining_for,
)
from wwaa_core.broker.effects import (
    ALLOWED_OPTIONAL_PARAMS_BY_ACTION,
    EFFECT_SPECS,
    OPTIONAL_PROPOSED_PARAM_KEYS,
    EffectSpec,
    ProposedEffect,
    admitted_fault_cost,
    effect_spec_for,
    extract_effect_value,
    verify_proposed_effect,
)
from wwaa_core.broker.owner_approval import OwnerActionApproval, check_action_approval
from wwaa_core.canonical import (
    CanonicalError,
    dumps,
    format_amount,
    format_index,
    loads_strict,
    parse_amount,
    parse_index,
)
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text, tag_for
from wwaa_core.errors import (
    BORDER_REASONS,
    DENY_REASONS,
    POC_REASONS,
    SUBSTATE_REASONS,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.mandates._pending_contract import normalize_per_action_limits
from wwaa_core.mandates.builder import CHILD_SIGN_SUITE, DEFAULT_DENIED_RIGHTS_ACTIONS
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark, SignedMandate
from wwaa_core.mandates.verify import (
    _merge_per_action_caps,
    asset_limits_map,
    audience_permits,
    mandate_per_action_limits,
    verify_mandate_chain,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose

CHECK_ORDER: tuple[str, ...] = (
    "draft_schema",
    "watermark_and_policy_epoch",
    "mandate_chain",
    "owner_only_act",
    "action_kind",
    "purpose_and_data_scope",
    "counterparty_and_audience",
    "pinned_terms_and_amounts",
    "budget_and_fees",
    "expiry",
    "rights",
)

TERMS_REQUIRED_ACTIONS: frozenset[str] = frozenset(
    kind.value for kind, spec in EFFECT_SPECS.items() if spec.requires_pinned_terms
)

_DENY_CLASS: frozenset[ReasonCode] = DENY_REASONS | BORDER_REASONS | POC_REASONS
_NONCE_DOMAIN_TAG = "wwaa-poc/v1/action_intent"


@dataclass(frozen=True, init=False)
class GateSnapshot:
    """All block-attested and node-local state supplied to the pure gate.

    Every value is caller-supplied data; the gate performs no I/O and reads no
    wall clock.

    Epoch separation:
    - ``ledger_epoch`` (backwards-compatible alias ``current_epoch``) is the
      ledger's logical clock (counted in hours), used ONLY for watermark age
      checks, mandate/draft/terms expiry, and signed-context ``not_before``.
    - ``policy_epoch`` is the account's monotonic policy counter read from
      ``account_state.policy_state["policy_epoch"]``, used ONLY for policy-epoch
      matching and signed-context ``policy_epoch``.

    An admitted fault (a disposition that names this principal) also reads:
    - ``owner_approvals``: what the owner has approved for this operation. Each approval is one of
      one exact intent, and the gate takes the one of the intent that it has just built.
    - ``owner_refused``: the owner has refused this disposition.
    - ``owner_decides``: the owner has refused another one on the same hold. The limit
      then no longer speaks for the owner, however low the cost is.
    - ``counterparty_expires_at``: the expiry of the other party's signature. The
      intent ends no later, or the owner could approve something that no longer counts.
    """

    account_state: AccountStateSnapshot | None
    ledger_epoch: int
    watermark: PolicyWatermark | None
    mandate_chain: tuple[SignedMandate, ...]
    budget_ledger: BudgetLedger
    execution_domain_digest: str
    pinned_terms: Mapping[str, PinnedTermsEntry] = field(default_factory=dict)
    operation_id: str | None = None
    audience: str | None = None
    endpoint_binding: str = "border-default"
    node_writer_fence: str | None = None
    proposed_amount: int | None = None
    proposed_fee_amount: int | None = None
    proposed_asset_id: str = FIXTURE_ASSET_ID
    owner_only_act: bool = False
    rights_grants: tuple[RightsGrant, ...] = field(default_factory=tuple)
    cited_module_digests: tuple[str, ...] = field(default_factory=tuple)
    has_unknown_critical_extension: bool = False
    procedure_current: bool = True
    reservation_pending: bool = False
    effect_unknown: bool = False
    request_nonce: str | None = None
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] = field(default_factory=dict)
    signer_purpose: SignPurpose = SignPurpose.WWAP_ENVELOPE
    signing_suite_id: str = CHILD_SIGN_SUITE
    proposed_effect: ProposedEffect | None = None
    ledger_issuer: str = "ledger"
    owner_approvals: tuple[OwnerActionApproval, ...] = ()
    owner_refused: bool = False
    owner_decides: bool = False
    counterparty_expires_at: int | None = None

    def __init__(
        self,
        account_state: AccountStateSnapshot | None,
        ledger_epoch: int | None = None,
        watermark: PolicyWatermark | None = None,
        mandate_chain: tuple[SignedMandate, ...] = (),
        budget_ledger: BudgetLedger | None = None,
        execution_domain_digest: str = "",
        pinned_terms: Mapping[str, PinnedTermsEntry] | None = None,
        operation_id: str | None = None,
        audience: str | None = None,
        endpoint_binding: str = "border-default",
        node_writer_fence: str | None = None,
        proposed_amount: int | None = None,
        proposed_fee_amount: int | None = None,
        proposed_asset_id: str = FIXTURE_ASSET_ID,
        owner_only_act: bool = False,
        rights_grants: tuple[RightsGrant, ...] = (),
        cited_module_digests: tuple[str, ...] = (),
        has_unknown_critical_extension: bool = False,
        procedure_current: bool = True,
        reservation_pending: bool = False,
        effect_unknown: bool = False,
        request_nonce: str | None = None,
        per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
        signer_purpose: SignPurpose = SignPurpose.WWAP_ENVELOPE,
        signing_suite_id: str = CHILD_SIGN_SUITE,
        proposed_effect: ProposedEffect | None = None,
        ledger_issuer: str = "ledger",
        *,
        current_epoch: int | None = None,
        owner_approvals: tuple[OwnerActionApproval, ...] = (),
        owner_refused: bool = False,
        owner_decides: bool = False,
        counterparty_expires_at: int | None = None,
    ) -> None:
        if ledger_epoch is not None and current_epoch is not None and ledger_epoch != current_epoch:
            raise ValueError("ledger_epoch and current_epoch alias disagree")
        resolved_epoch = ledger_epoch if ledger_epoch is not None else current_epoch
        if resolved_epoch is None:
            raise TypeError("GateSnapshot requires ledger_epoch (or current_epoch alias)")
        object.__setattr__(self, "account_state", account_state)
        object.__setattr__(self, "ledger_epoch", resolved_epoch)
        object.__setattr__(self, "watermark", watermark)
        object.__setattr__(self, "mandate_chain", mandate_chain)
        object.__setattr__(
            self, "budget_ledger", BudgetLedger.empty() if budget_ledger is None else budget_ledger
        )
        object.__setattr__(self, "execution_domain_digest", execution_domain_digest)
        object.__setattr__(self, "pinned_terms", {} if pinned_terms is None else pinned_terms)
        object.__setattr__(self, "operation_id", operation_id)
        object.__setattr__(self, "audience", audience)
        object.__setattr__(self, "endpoint_binding", endpoint_binding)
        object.__setattr__(self, "node_writer_fence", node_writer_fence)
        object.__setattr__(self, "proposed_amount", proposed_amount)
        object.__setattr__(self, "proposed_fee_amount", proposed_fee_amount)
        object.__setattr__(self, "proposed_asset_id", proposed_asset_id)
        object.__setattr__(self, "owner_only_act", owner_only_act)
        object.__setattr__(self, "rights_grants", rights_grants)
        object.__setattr__(self, "cited_module_digests", cited_module_digests)
        object.__setattr__(self, "has_unknown_critical_extension", has_unknown_critical_extension)
        object.__setattr__(self, "procedure_current", procedure_current)
        object.__setattr__(self, "reservation_pending", reservation_pending)
        object.__setattr__(self, "effect_unknown", effect_unknown)
        object.__setattr__(self, "request_nonce", request_nonce)
        object.__setattr__(
            self, "per_action_limits", {} if per_action_limits is None else per_action_limits
        )
        object.__setattr__(self, "signer_purpose", signer_purpose)
        object.__setattr__(self, "signing_suite_id", signing_suite_id)
        object.__setattr__(self, "proposed_effect", proposed_effect)
        object.__setattr__(self, "ledger_issuer", ledger_issuer)
        object.__setattr__(self, "owner_approvals", owner_approvals)
        object.__setattr__(self, "owner_refused", owner_refused)
        object.__setattr__(self, "owner_decides", owner_decides)
        object.__setattr__(self, "counterparty_expires_at", counterparty_expires_at)

    @property
    def current_epoch(self) -> int:
        """Backwards-compatible read alias for ``ledger_epoch``."""
        return self.ledger_epoch


@dataclass(frozen=True)
class GateEvaluation:
    """Deterministic output of ``evaluate(draft, snapshot, *, proposed_effect=None)``.

    ``decision_record`` is always a validated ``gate.decision`` dict and
    ``decision_bytes`` is its exact RFC 8785 canonical JSON encoding.
    ``signed_context_bytes``, ``effect_payload_bytes``, ``action_intent``,
    ``authorization``, and ``verified_mandate_chain`` are populated ONLY when
    ``decision is Decision.ALLOW`` (Ruling 14). ``budget_reservation`` is
    populated ONLY on ``ALLOW`` for value-carrying action kinds, and for an
    admitted fault that fits into the mandate's limit.
    ``dispatch_envelope`` is always ``None`` (purpose ``DISPATCH`` is retired).

    ``approval_intent`` and ``approval_payload`` are populated ONLY when the owner
    has to decide: the exact intent that an approval would allow, and the record
    it would sign. ``owner_approval`` is the approval that an ``ALLOW`` rests on.
    """

    decision: Decision
    sub_state: SubState | None
    reason_codes: tuple[ReasonCode, ...]
    decision_record: dict[str, Any]
    decision_bytes: bytes
    action_intent: dict[str, Any] | None = None
    authorization: dict[str, Any] | None = None
    dispatch_envelope: dict[str, Any] | None = None
    signed_context: dict[str, Any] | None = None
    signed_context_bytes: bytes | None = None
    budget_reservation: BudgetReservation | None = None
    effective_term_cid: str | None = None
    effect_payload_type: str | None = None
    effect_payload: dict[str, Any] | None = None
    effect_payload_bytes: bytes | None = None
    verified_mandate_chain: tuple[SignedMandate, ...] = ()
    approval_intent: dict[str, Any] | None = None
    approval_payload: dict[str, Any] | None = None
    owner_approval: OwnerActionApproval | None = None


def protocol_terms_amounts(entry: PinnedTermsEntry) -> tuple[str, int, int]:
    """Extract ``(asset_id, all_in_amount, fee_total)`` from typed ``protocol_terms`` only.

    Never reads ``entry.terms['app_terms']['body']``.
    """
    terms = validate("terms", dict(entry.terms))
    asset_id: str = terms["asset_id"]
    holds = terms["holds"]
    if holds:
        base_amount = sum(parse_amount(h["amount"]) for h in holds)
    else:
        base_amount = parse_amount(terms["price"])
    fee_total = sum(parse_amount(f["amount"]) for f in terms["fees"]) + sum(
        parse_amount(r["fee"]) for r in terms["rights_dependencies"]
    )
    all_in_amount = base_amount + entry.carry_amount
    return asset_id, all_in_amount, fee_total


def _append_unique(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def _fallback_intent_digest(raw_draft: Any) -> str:
    if isinstance(raw_draft, bytes):
        payload = raw_draft
    else:
        payload = repr(raw_draft).encode("utf-8", errors="replace")
    return digest_text(digest(tag_for("action_intent"), payload))


def _deterministic_nonce(
    *,
    operation_id: str,
    principal_id: str,
    policy_epoch: str,
    execution_domain_digest: str,
) -> str:
    preimage = dumps(
        {
            "execution_domain_digest": execution_domain_digest,
            "operation_id": operation_id,
            "policy_epoch": policy_epoch,
            "principal_id": principal_id,
        }
    )
    return digest(_NONCE_DOMAIN_TAG, preimage)[:32].hex()


def _finalize_stop(
    *,
    operation_id: str,
    intent_digest: str,
    reasons: list[ReasonCode],
    effective_term_cid: str | None = None,
) -> GateEvaluation:
    deny_codes = [code for code in reasons if code in _DENY_CLASS]
    indet_codes = [code for code in reasons if code not in _DENY_CLASS]

    if deny_codes:
        ordered = tuple(deny_codes + indet_codes)
        decision = Decision.DENY
        sub_state: SubState | None = None
        stage = Stage.DENIED
    else:
        ordered = tuple(indet_codes) if indet_codes else (ReasonCode.VERIFICATION_UNAVAILABLE,)
        decision = Decision.INDETERMINATE
        primary = ordered[0]
        if primary in SUBSTATE_REASONS[SubState.STALE]:
            sub_state = SubState.STALE
            stage = Stage.DRAFT
        elif primary in SUBSTATE_REASONS[SubState.NEEDS_APPROVAL]:
            sub_state = SubState.NEEDS_APPROVAL
            stage = Stage.DRAFT
        else:
            sub_state = SubState.PENDING
            stage = Stage.UNKNOWN if primary is ReasonCode.EFFECT_UNKNOWN else Stage.RESERVED

    record = validate(
        "gate.decision",
        {
            "schema": "wwaa-poc/gate.decision/1",
            "operation_id": operation_id,
            "decision": decision.value,
            "sub_state": None if sub_state is None else sub_state.value,
            "reason_codes": [code.value for code in ordered],
            "stage": stage.value,
            "action_intent_digest": intent_digest,
            "signer_invoked": False,
        },
    )
    return GateEvaluation(
        decision=decision,
        sub_state=sub_state,
        reason_codes=ordered,
        decision_record=record,
        decision_bytes=dumps(record),
        effective_term_cid=effective_term_cid,
    )


def evaluate(
    draft: Mapping[str, Any] | bytes,
    snapshot: GateSnapshot,
    *,
    proposed_effect: ProposedEffect | None = None,
) -> GateEvaluation:
    """Evaluate an unsigned ``draft_intent`` and proposed outbound record against a pure ``GateSnapshot``.

    Never performs I/O, never accesses wall-clock time or randomness, and never
    touches secret key material. Fails closed on any unexpected exception.
    """
    try:
        return _evaluate_inner(draft, snapshot, proposed_effect=proposed_effect)
    except Exception:
        safe_op = "op-fail-closed"
        if isinstance(snapshot, GateSnapshot) and snapshot.operation_id:
            safe_op = snapshot.operation_id
        return _finalize_stop(
            operation_id=safe_op,
            intent_digest=_fallback_intent_digest(draft),
            reasons=[ReasonCode.VERIFICATION_UNAVAILABLE],
        )


def _evaluate_inner(
    draft: Mapping[str, Any] | bytes,
    snapshot: GateSnapshot,
    *,
    proposed_effect: ProposedEffect | None,
) -> GateEvaluation:
    if not isinstance(snapshot, GateSnapshot):
        return _finalize_stop(
            operation_id="op-invalid-snapshot",
            intent_digest=_fallback_intent_digest(draft),
            reasons=[ReasonCode.VERIFICATION_UNAVAILABLE],
        )

    if (
        isinstance(snapshot.ledger_epoch, bool)
        or not isinstance(snapshot.ledger_epoch, int)
        or snapshot.ledger_epoch < 0
    ):
        return _finalize_stop(
            operation_id=snapshot.operation_id or "op-invalid-epoch",
            intent_digest=_fallback_intent_digest(draft),
            reasons=[ReasonCode.VERIFICATION_UNAVAILABLE],
        )

    # Step 1: draft_schema
    try:
        if isinstance(draft, bytes):
            parsed = loads_strict(draft, reject_noncanonical=True)
        elif isinstance(draft, Mapping):
            parsed = dict(draft)
        else:
            raise CanonicalError("draft must be a mapping or canonical JSON bytes")
        validated_draft = validate("draft_intent", parsed)
    except (ValueError, TypeError, SchemaError, CanonicalError):
        return _finalize_stop(
            operation_id=snapshot.operation_id or "op-malformed",
            intent_digest=_fallback_intent_digest(draft),
            reasons=[ReasonCode.UNTYPED_PROPOSAL],
        )

    operation_id = snapshot.operation_id or validated_draft["proposal_id"]
    draft_digest = digest_text(record_digest("draft_intent", validated_draft))
    reasons: list[ReasonCode] = []

    if snapshot.has_unknown_critical_extension:
        _append_unique(reasons, ReasonCode.UNKNOWN_CRITICAL_EXTENSION)

    # Purpose DISPATCH is retired per Ruling 14: only WWAP_ENVELOPE is accepted.
    if snapshot.signer_purpose is not SignPurpose.WWAP_ENVELOPE:
        _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    if (
        proposed_effect is not None
        and snapshot.proposed_effect is not None
        and proposed_effect != snapshot.proposed_effect
    ):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    effective_proposed = proposed_effect if proposed_effect is not None else snapshot.proposed_effect

    action_kind: str = validated_draft["action_kind"]
    spec: EffectSpec | None = effect_spec_for(action_kind)
    if spec is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    else:
        # Finding 30: any optional proposed_params key not checked for this action kind is refused.
        allowed_opt = ALLOWED_OPTIONAL_PARAMS_BY_ACTION.get(spec.action_kind, frozenset())
        pp = validated_draft["proposed_params"]
        for opt_key in OPTIONAL_PROPOSED_PARAM_KEYS:
            if opt_key in pp and pp[opt_key] is not None and opt_key not in allowed_opt:
                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    # Step 2: watermark_and_policy_epoch
    watermark_stale = False
    policy_state: dict[str, Any] | None = None
    if snapshot.account_state is None:
        _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
    else:
        try:
            policy_state = validate("account.policy_state", dict(snapshot.account_state.policy_state))
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
            policy_state = None

    if snapshot.watermark is None:
        watermark_stale = True
        _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)
    else:
        wm = snapshot.watermark
        if (
            isinstance(wm.observed_epoch, bool)
            or isinstance(wm.max_status_age, bool)
            or wm.observed_epoch < 0
            or wm.max_status_age < 0
            or snapshot.ledger_epoch < wm.observed_epoch
            or (snapshot.ledger_epoch - wm.observed_epoch) > wm.max_status_age
            or (policy_state is not None and wm.checkpoint_digest != policy_state["checkpoint_digest"])
        ):
            watermark_stale = True
            _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)

    if (
        not watermark_stale
        and snapshot.account_state is not None
        and snapshot.account_state.active_writer_fence is not None
        and snapshot.node_writer_fence != snapshot.account_state.active_writer_fence
    ):
        _append_unique(reasons, ReasonCode.WRITER_FENCED)

    if not snapshot.procedure_current:
        _append_unique(reasons, ReasonCode.PROCEDURE_NOT_CURRENT)
    if snapshot.reservation_pending:
        _append_unique(reasons, ReasonCode.RESERVATION_PENDING)
    if snapshot.effect_unknown:
        _append_unique(reasons, ReasonCode.EFFECT_UNKNOWN)

    # Step 3 & 4: owner_only_act vs mandate_chain
    if snapshot.owner_only_act:
        _append_unique(reasons, ReasonCode.APPROVAL_REQUIRED)
        return _finalize_stop(
            operation_id=operation_id,
            intent_digest=draft_digest,
            reasons=reasons,
            effective_term_cid=validated_draft["proposed_params"]["term_cid"],
        )

    effective_mandate: dict[str, Any] | None = None
    leaf_mandate_digest: str | None = None
    leaf_delegate_key_id: str | None = None
    if snapshot.account_state is not None:
        chain_result = verify_mandate_chain(
            snapshot.mandate_chain,
            snapshot.account_state,
            ledger_epoch=snapshot.ledger_epoch,
            check_policy_freshness=not watermark_stale,
            per_action_limits=snapshot.per_action_limits,
        )
        for code in chain_result.reason_codes:
            _append_unique(reasons, code)
        effective_mandate = chain_result.effective_mandate
        if chain_result.mandate_digests:
            leaf_mandate_digest = chain_result.mandate_digests[-1]
        leaf_delegate_key_id = chain_result.leaf_delegate_key_id

    target_audience = snapshot.audience or validated_draft["recipient_authority_id"]

    # Step 5: action_kind
    if effective_mandate is not None:
        if action_kind not in effective_mandate["allowed_actions"]:
            _append_unique(reasons, ReasonCode.ACTION_NOT_IN_MANDATE)

    # Step 6: purpose_and_data_scope
    if effective_mandate is not None:
        if validated_draft["purpose"] not in effective_mandate["purpose_rules"]:
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)
        if not set(validated_draft["data_scope"]).issubset(set(effective_mandate["data_scope"])):
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)

    # Step 7: counterparty_and_audience
    if effective_mandate is not None:
        if validated_draft["recipient_authority_id"] not in effective_mandate["recipient_rules"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        if not audience_permits(effective_mandate["audience"], target_audience):
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)

    # Step 8: pinned_terms_and_amounts + proposed outbound effect verification (never reads app_terms.body)
    carries_value = bool(spec is not None and spec.carries_value)
    requires_terms = bool(spec is not None and spec.requires_pinned_terms)

    term_cid: str | None = validated_draft["proposed_params"]["term_cid"]
    pinned_entry: PinnedTermsEntry | None = None
    validated_terms: dict[str, Any] | None = None
    terms_cid_ok = False

    if term_cid is None:
        if requires_terms:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
    else:
        pinned_entry = snapshot.pinned_terms.get(term_cid)
        if pinned_entry is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
        else:
            try:
                validated_terms = validate("terms", dict(pinned_entry.terms))
                computed_cid = digest_text(record_digest("terms", validated_terms))
            except (ValueError, TypeError, SchemaError, CanonicalError):
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
                validated_terms = None
            else:
                if computed_cid != term_cid:
                    _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
                else:
                    terms_cid_ok = True
                    draft_app_terms = validated_draft["proposed_params"]["app_terms"]
                    if draft_app_terms is not None:
                        if record_digest("app_terms", draft_app_terms) != record_digest(
                            "app_terms", validated_terms["app_terms"]
                        ):
                            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)

                    # Finding 9 / Ruling 14: payee fixed by attested bond terms must be present,
                    # match the draft's recipient, and satisfy recipient_rules for value-carrying kinds.
                    # Fee legs are bound by term_cid and all-in/fee limits, NOT recipient_rules.
                    if carries_value:
                        bond_payee = pinned_entry.payee_account_id
                        if bond_payee is None or bond_payee != validated_draft["recipient_authority_id"]:
                            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
                        elif (
                            effective_mandate is not None
                            and bond_payee not in effective_mandate["recipient_rules"]
                        ):
                            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)

    validated_effect: dict[str, Any] | None = None
    effect_bytes: bytes | None = None
    effect_digest: str | None = None
    if spec is not None:
        validated_effect, effect_bytes, effect_digest, effect_reasons = verify_proposed_effect(
            action_kind=spec.action_kind,
            draft=validated_draft,
            proposed=effective_proposed,
            pinned_entry=pinned_entry if terms_cid_ok else None,
            validated_terms=validated_terms if terms_cid_ok else None,
            term_cid=term_cid,
            principal_id=(
                effective_mandate["principal_id"] if effective_mandate is not None else None
            ),
            ledger_issuer=snapshot.ledger_issuer,
        )
        for code in effect_reasons:
            _append_unique(reasons, code)

    # Finding 21 / Ruling 14: only value-carrying action kinds charge / reserve mandate budget.
    resolved_asset_id = snapshot.proposed_asset_id
    resolved_amount = 0
    resolved_fee = 0
    if not carries_value:
        if validated_terms is not None and terms_cid_ok:
            resolved_asset_id = validated_terms["asset_id"]
    elif terms_cid_ok and pinned_entry is not None:
        resolved_asset_id, resolved_amount, resolved_fee = protocol_terms_amounts(pinned_entry)
        if snapshot.proposed_amount is not None and snapshot.proposed_amount != resolved_amount:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if snapshot.proposed_fee_amount is not None and snapshot.proposed_fee_amount != resolved_fee:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
    elif validated_effect is not None and effective_proposed is not None and spec is not None:
        eff_val = extract_effect_value(spec.action_kind, effective_proposed.payload_type, validated_effect)
        resolved_asset_id = eff_val.asset_id or snapshot.proposed_asset_id
        resolved_amount = eff_val.amount
        resolved_fee = eff_val.fee
        if snapshot.proposed_amount is not None and snapshot.proposed_amount != resolved_amount:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if snapshot.proposed_fee_amount is not None and snapshot.proposed_fee_amount != resolved_fee:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
    else:
        resolved_amount = snapshot.proposed_amount or 0
        resolved_fee = snapshot.proposed_fee_amount or 0

    # Whoever admits a fault of its own is charged with the most that it can cost. The other
    # party signs the same record and is charged nothing.
    fault = admitted_fault_cost(
        effective_proposed.payload_type if effective_proposed is not None else None,
        validated_effect,
        effective_mandate["principal_id"] if effective_mandate is not None else None,
    )
    needs_owner = False
    if fault is not None:
        resolved_asset_id, resolved_amount = fault
        if snapshot.owner_refused:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    # Step 9: budget_and_fees
    budget_key: BudgetKey | None = None
    if effective_mandate is not None:
        budget_key = BudgetKey(
            principal_id=effective_mandate["principal_id"],
            budget_authority_id=effective_mandate["budget_authority_id"],
            asset_id=resolved_asset_id,
        )
        asset_caps = asset_limits_map(effective_mandate["per_asset_limits"])
        fee_caps = asset_limits_map(effective_mandate["fee_limits"])
        body_action_caps = mandate_per_action_limits(effective_mandate)
        if asset_caps is None or fee_caps is None or body_action_caps is None:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        else:
            side_action_caps: dict[tuple[str, str], int] = {}
            if leaf_mandate_digest is not None and leaf_mandate_digest in snapshot.per_action_limits:
                try:
                    side_action_caps = normalize_per_action_limits(
                        snapshot.per_action_limits[leaf_mandate_digest]
                    )
                except (ValueError, CanonicalError):
                    _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            merged_action_caps = _merge_per_action_caps(body_action_caps, side_action_caps)
            # A frozen slice is bounded by the owner's action cap. It does
            # not spend the amount a second time.
            if action_kind == "DISPUTE_SUBMIT" and validated_effect and "held_amount" in validated_effect:
                slice_cap = merged_action_caps.get((action_kind, validated_effect["asset_id"]))
                if slice_cap is not None and parse_amount(validated_effect["held_amount"]) > slice_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)

            if resolved_amount < 0 or resolved_fee < 0:
                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            if fault is not None:
                # More than the limit has left is for the owner to decide. The action cap above
                # bounds the size of the slice, and no approval of the cost lifts it.
                asset_limit = asset_caps.get(resolved_asset_id, 0)
                needs_owner = snapshot.owner_decides or resolved_amount > remaining_for(
                    snapshot.budget_ledger, budget_key, asset_limit
                )
            elif resolved_amount > 0:
                asset_limit = asset_caps.get(resolved_asset_id)
                if asset_limit is None:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                else:
                    rem = remaining_for(snapshot.budget_ledger, budget_key, asset_limit)
                    if resolved_amount > rem:
                        _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                action_cap = merged_action_caps.get((action_kind, resolved_asset_id))
                if action_cap is not None and resolved_amount > action_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
            if resolved_fee > 0:
                fee_limit = fee_caps.get(resolved_asset_id)
                if fee_limit is None or resolved_fee > fee_limit:
                    _append_unique(reasons, ReasonCode.FEE_LIMIT_EXCEEDED)

            # Finding 21: PAY_HOLD reserves once per accepted term_cid.
            if spec is not None and spec.action_kind is ActionKind.PAY_HOLD and term_cid is not None:
                if is_term_funded(snapshot.budget_ledger, budget_key, term_cid):
                    _append_unique(reasons, ReasonCode.NONCE_REPLAY)

    # Step 10: expiry (against ledger logical clock, never policy_epoch)
    draft_expires_at = parse_index(validated_draft["expires_at"])
    if snapshot.ledger_epoch >= draft_expires_at:
        _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
    if effective_mandate is not None and snapshot.ledger_epoch >= parse_index(
        effective_mandate["expires_at"]
    ):
        _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
    if pinned_entry is not None and pinned_entry.expires_at is not None:
        if snapshot.ledger_epoch >= pinned_entry.expires_at:
            _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)

    if (
        fault is not None
        and snapshot.counterparty_expires_at is not None
        and snapshot.ledger_epoch >= snapshot.counterparty_expires_at
    ):
        _append_unique(reasons, ReasonCode.VALIDITY_EXPIRED)

    # Step 11: rights (AI training, redistribution, consult-only module citation)
    _check_rights(
        reasons,
        action_kind=action_kind,
        rights_grants=snapshot.rights_grants,
        cited_module_digests=snapshot.cited_module_digests,
        pinned_entry=pinned_entry,
    )

    if reasons:
        return _finalize_stop(
            operation_id=operation_id,
            intent_digest=draft_digest,
            reasons=reasons,
            effective_term_cid=term_cid,
        )

    assert spec is not None
    assert effective_mandate is not None
    assert policy_state is not None
    assert leaf_mandate_digest is not None
    assert budget_key is not None

    return _finalize_allow(
        spec=spec,
        draft=validated_draft,
        draft_digest=draft_digest,
        snapshot=snapshot,
        operation_id=operation_id,
        target_audience=target_audience,
        policy_state=policy_state,
        effective_mandate=effective_mandate,
        leaf_mandate_digest=leaf_mandate_digest,
        leaf_delegate_key_id=leaf_delegate_key_id,
        term_cid=term_cid,
        pinned_entry=pinned_entry,
        validated_terms=validated_terms,
        budget_key=budget_key,
        resolved_asset_id=resolved_asset_id,
        resolved_amount=resolved_amount,
        resolved_fee=resolved_fee,
        proposed_effect=effective_proposed,
        validated_effect=validated_effect,
        effect_bytes=effect_bytes,
        effect_digest=effect_digest,
        admits_fault=fault is not None,
        needs_owner=needs_owner,
    )


def _check_rights(
    reasons: list[ReasonCode],
    *,
    action_kind: str,
    rights_grants: tuple[RightsGrant, ...],
    cited_module_digests: tuple[str, ...],
    pinned_entry: PinnedTermsEntry | None,
) -> None:
    def consented(grant: RightsGrant) -> bool:
        # The BOM, licence and counterparty's commerce.quote identify other
        # objects. Each grant names its own consenting quote in the pinned set.
        quote = grant.consented_quote_digest
        return pinned_entry is not None and bool(quote) and quote in pinned_entry.consented_quote_digests

    # Default-deny rule for AI_TRAINING and REDISTRIBUTE
    if action_kind in DEFAULT_DENIED_RIGHTS_ACTIONS:
        if not rights_grants:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        else:
            explicitly_allowed = any(action_kind in g.allowed_actions for g in rights_grants)
            explicitly_denied = any(
                action_kind in g.denied_actions or g.consult_only for g in rights_grants
            )
            if explicitly_denied or not explicitly_allowed:
                _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    cited = set(cited_module_digests)
    if cited.difference(g.resource_digest for g in rights_grants):
        _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    for grant in rights_grants:
        if action_kind in grant.denied_actions:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        elif action_kind not in grant.allowed_actions:
            if action_kind in DEFAULT_DENIED_RIGHTS_ACTIONS:
                _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
            else:
                _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)

        needs_quote = grant.requires_consented_quote or (grant.consult_only and grant.resource_digest in cited)
        if needs_quote and not consented(grant):
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)


def _finalize_allow(
    *,
    spec: EffectSpec,
    draft: dict[str, Any],
    draft_digest: str,
    snapshot: GateSnapshot,
    operation_id: str,
    target_audience: str,
    policy_state: dict[str, Any],
    effective_mandate: dict[str, Any],
    leaf_mandate_digest: str,
    leaf_delegate_key_id: str | None,
    term_cid: str | None,
    pinned_entry: PinnedTermsEntry | None,
    validated_terms: dict[str, Any] | None,
    budget_key: BudgetKey,
    resolved_asset_id: str,
    resolved_amount: int,
    resolved_fee: int,
    proposed_effect: ProposedEffect | None,
    validated_effect: dict[str, Any] | None,
    effect_bytes: bytes | None,
    effect_digest: str | None,
    admits_fault: bool,
    needs_owner: bool,
) -> GateEvaluation:
    nonce = snapshot.request_nonce or _deterministic_nonce(
        operation_id=operation_id,
        principal_id=effective_mandate["principal_id"],
        policy_epoch=policy_state["policy_epoch"],
        execution_domain_digest=snapshot.execution_domain_digest,
    )

    expiry_candidates = [
        parse_index(draft["expires_at"]),
        parse_index(effective_mandate["expires_at"]),
    ]
    if pinned_entry is not None and pinned_entry.expires_at is not None:
        expiry_candidates.append(pinned_entry.expires_at)
    if admits_fault and snapshot.counterparty_expires_at is not None:
        expiry_candidates.append(snapshot.counterparty_expires_at)
    effective_expiry = format_index(min(expiry_candidates))

    wire_audience = (
        proposed_effect.audience
        if (spec.sends_outbound and proposed_effect is not None)
        else target_audience
    )
    data_scope_digest = digest_text(digest(_NONCE_DOMAIN_TAG, dumps(draft["data_scope"])))
    execution_params_digest = (
        term_cid if (term_cid is not None and validated_terms is not None) else draft_digest
    )
    all_in_limits = (
        [{"asset_id": resolved_asset_id, "max_amount": format_amount(resolved_amount)}]
        if admits_fault or (spec.carries_value and resolved_amount > 0)
        else []
    )

    action_intent_data: dict[str, Any] = {
        "schema": "wwaa-poc/action_intent/1",
        "client_profile": "WWAAA-CLIENT/1.0",
        "original_operation_id": operation_id,
        "principal_id": effective_mandate["principal_id"],
        "delegate_id": effective_mandate["delegate_id"],
        "recipient_authority_id": draft["recipient_authority_id"],
        "endpoint_binding": snapshot.endpoint_binding,
        "action_kind": draft["action_kind"],
        "purpose": draft["purpose"],
        "data_scope_digest": data_scope_digest,
        "payload_digest": draft_digest,
        "procedure_digest": effective_mandate["procedure_digest"],
        "runtime_profile_digest": effective_mandate["runtime_profile_digest"],
        "execution_params_digest": execution_params_digest,
        "term_cid": term_cid,
        "prior_binding_digest": draft["proposed_params"]["in_reply_to"],
        "all_in_asset_limits": all_in_limits,
        "source_manifest_digest": draft["source_manifest_digest"],
        "audience": wire_audience,
        "nonce": nonce,
        "expires_at": effective_expiry,
    }
    if spec.sends_outbound:
        assert proposed_effect is not None and effect_digest is not None
        action_intent_data["effect_payload_type"] = proposed_effect.payload_type
        action_intent_data["effect_payload_digest"] = effect_digest

    action_intent = validate_action_intent_with_effect(
        action_intent_data,
        require_effect_binding=spec.sends_outbound,
    )
    action_intent_digest = action_intent_digest_with_effect(action_intent)

    # An approval that the owner has given is used even if the limit would be enough by now.
    # Otherwise a retry could change from the one to the other while the action is on its way.
    approval: OwnerActionApproval | None = None
    for given in snapshot.owner_approvals if admits_fault else ():
        assert snapshot.account_state is not None
        cold_root_key_id = str(snapshot.account_state.keyset["cold_root_key_id"])
        if not check_action_approval(
            given,
            action_intent=action_intent,
            cold_root_key=snapshot.account_state.keys.get(cold_root_key_id),
            cold_root_key_id=cold_root_key_id,
            policy_epoch=parse_index(policy_state["policy_epoch"]),
            execution_domain_digest=snapshot.execution_domain_digest,
        ):
            approval = given
            break
    if needs_owner and approval is None:
        return replace(
            _finalize_stop(
                operation_id=operation_id,
                intent_digest=action_intent_digest,
                reasons=[ReasonCode.APPROVAL_REQUIRED],
                effective_term_cid=term_cid,
            ),
            approval_intent=action_intent,
            approval_payload=validated_effect,
        )

    authorization = validate(
        "authorization",
        {
            "schema": "wwaa-poc/authorization/1",
            "action_intent_digest": action_intent_digest,
            "binding_kind": "MANDATE" if approval is None else "APPROVAL",
            "binding_digest": leaf_mandate_digest if approval is None else approval.digest,
        },
    )

    suite_id = snapshot.signing_suite_id
    if (
        leaf_delegate_key_id is not None
        and snapshot.account_state is not None
        and leaf_delegate_key_id in snapshot.account_state.keys
    ):
        suite_id = snapshot.account_state.keys[leaf_delegate_key_id]["suite_id"]

    ctx_payload_digest = effect_digest if (spec.sends_outbound and effect_digest is not None) else action_intent_digest
    signed_context = validate_signed_context_with_mandate(
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": suite_id,
            "execution_domain_digest": snapshot.execution_domain_digest,
            "account_id": effective_mandate["principal_id"],
            "policy_epoch": policy_state["policy_epoch"],
            "authority_id": effective_mandate["delegate_id"],
            "purpose": SignPurpose.WWAP_ENVELOPE.value,
            "audience": wire_audience,
            "operation_id": operation_id,
            "nonce": nonce,
            "validity_and_fence": {
                "not_before": format_index(snapshot.ledger_epoch),
                "expires_at": effective_expiry,
                "writer_fence": (
                    snapshot.account_state.active_writer_fence
                    if snapshot.account_state is not None
                    else None
                ),
            },
            "keyset_commitment": policy_state["keyset_commitment"],
            "payload_digest": ctx_payload_digest,
            "mandate_digest": leaf_mandate_digest,
        },
        require_mandate_digest=True,
    )
    signed_context_bytes = dumps(signed_context)

    # What the owner approved on its own uses nothing of the mandate's limit.
    reservation: BudgetReservation | None = None
    if (admits_fault and approval is None and resolved_amount > 0) or (
        spec.carries_value
        and (resolved_amount > 0 or (spec.action_kind is ActionKind.PAY_HOLD and term_cid is not None))
    ):
        if spec.action_kind is ActionKind.PAY_HOLD and term_cid is not None:
            res_id = f"res:pay_hold:{budget_key.budget_authority_id}:{term_cid}"
            res_term_cid: str | None = term_cid
        else:
            res_id = f"res:{operation_id}:{budget_key.budget_authority_id}"
            res_term_cid = None
        reservation = BudgetReservation(
            reservation_id=res_id,
            key=budget_key,
            operation_id=operation_id,
            amount=resolved_amount,
            fee_amount=resolved_fee,
            term_cid=res_term_cid,
        )

    decision_record = validate(
        "gate.decision",
        {
            "schema": "wwaa-poc/gate.decision/1",
            "operation_id": operation_id,
            "decision": Decision.ALLOW.value,
            "sub_state": None,
            "reason_codes": [],
            "stage": Stage.ELIGIBLE.value,
            "action_intent_digest": action_intent_digest,
            "signer_invoked": False,
        },
    )
    return GateEvaluation(
        decision=Decision.ALLOW,
        sub_state=None,
        reason_codes=(),
        decision_record=decision_record,
        decision_bytes=dumps(decision_record),
        action_intent=action_intent,
        authorization=authorization,
        dispatch_envelope=None,
        signed_context=signed_context,
        signed_context_bytes=signed_context_bytes,
        budget_reservation=reservation,
        effective_term_cid=term_cid,
        effect_payload_type=(proposed_effect.payload_type if spec.sends_outbound and proposed_effect is not None else None),
        effect_payload=validated_effect if spec.sends_outbound else None,
        effect_payload_bytes=effect_bytes if spec.sends_outbound else None,
        verified_mandate_chain=tuple(snapshot.mandate_chain),
        owner_approval=approval,
    )

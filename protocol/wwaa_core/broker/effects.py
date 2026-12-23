"""Closed action-to-outbound-effect table shared by the gate and isolated signer.

Implements Ruling 14 ("What is signed is what the gate decided" [2, 3, 19] and
"What is charged" [18, 21, 30]):
- Every ``ActionKind`` in ``wwaa_core.actions`` has one explicit entry in
  ``EFFECT_SPECS`` stating:
  - which wire record type(s) it may produce (``allowed_payload_types``),
  - who the WWAP envelope audience must be (``AudienceRule.LEDGER`` for the
    ledger issuer or ``AudienceRule.RECIPIENT`` for the draft's counterparty),
  - whether the action carries value (``carries_value``) and therefore reserves
    mandate budget,
  - whether the action requires pinned terms (``requires_pinned_terms``),
  - how the record's value ``(asset_id, amount, fee)`` is read directly from
    the wire record itself (used identically by ``evaluate`` and
    ``recheck_gated_send``).
- The table is closed: any action kind not listed, or any wire record type not
  listed for that action kind, is refused.
- Domain-agnostic: contains no application-domain vocabulary.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker._pending_contract import PinnedTermsEntry
from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_amount, parse_index
from wwaa_core.dst import RECORD_TYPES, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate


class AudienceRule(Enum):
    """Who the WWAP envelope's ``signed.context.audience`` must name."""

    LEDGER = "LEDGER"
    RECIPIENT = "RECIPIENT"
    NONE = "NONE"


@dataclass(frozen=True)
class EffectValue:
    """Value read directly from an outbound wire record (exact integer micro-units)."""

    asset_id: str | None
    amount: int
    fee: int


@dataclass(frozen=True)
class ProposedEffect:
    """Outbound wire record proposed alongside a draft for gate evaluation."""

    payload_type: str
    payload: Mapping[str, Any] | bytes
    audience: str


@dataclass(frozen=True)
class EffectSpec:
    """Closed specification for one ``ActionKind``'s outbound wire effect."""

    action_kind: ActionKind
    allowed_payload_types: tuple[str, ...]
    audience_rule: AudienceRule
    carries_value: bool
    sends_outbound: bool
    requires_pinned_terms: bool
    payload_audience_overrides: Mapping[str, AudienceRule] = field(default_factory=dict)

    def audience_for(self, payload_type: str) -> AudienceRule | None:
        """Return the required audience rule for ``payload_type`` or ``None`` if disallowed."""
        if payload_type not in self.allowed_payload_types:
            return None
        return self.payload_audience_overrides.get(payload_type, self.audience_rule)


# Closed mapping covering EVERY ActionKind in wwaa_core.actions.
EFFECT_SPECS: Mapping[ActionKind, EffectSpec] = {
    ActionKind.DISCOVER: EffectSpec(
        action_kind=ActionKind.DISCOVER,
        allowed_payload_types=("route.interest",),
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=False,
    ),
    ActionKind.PUBLISH: EffectSpec(
        action_kind=ActionKind.PUBLISH,
        allowed_payload_types=("route.advert", "rights.grant", "rights.license", "royalty_policy"),
        payload_audience_overrides={
            "rights.grant": AudienceRule.LEDGER,
            "rights.license": AudienceRule.LEDGER,
            "royalty_policy": AudienceRule.LEDGER,
        },
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=False,
    ),
    ActionKind.QUOTE_OFFER: EffectSpec(
        action_kind=ActionKind.QUOTE_OFFER,
        allowed_payload_types=("commerce.quote",),
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.QUOTE_ACCEPT: EffectSpec(
        action_kind=ActionKind.QUOTE_ACCEPT,
        allowed_payload_types=("commerce.acceptance",),
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.PAY_HOLD: EffectSpec(
        action_kind=ActionKind.PAY_HOLD,
        allowed_payload_types=("terms",),
        audience_rule=AudienceRule.LEDGER,
        carries_value=True,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.CONSULT_EXECUTE: EffectSpec(
        action_kind=ActionKind.CONSULT_EXECUTE,
        allowed_payload_types=("rights.use_receipt", "completion.attestation"),
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=True,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.DISPUTE_SUBMIT: EffectSpec(
        action_kind=ActionKind.DISPUTE_SUBMIT,
        allowed_payload_types=("dispute.case_intent", "dispute.evidence", "dispute.disposition"),
        audience_rule=AudienceRule.LEDGER,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=True,
        payload_audience_overrides={"dispute.evidence": AudienceRule.RECIPIENT},
    ),
    ActionKind.HOLD_RELEASE: EffectSpec(
        action_kind=ActionKind.HOLD_RELEASE,
        allowed_payload_types=("vouch.instruction",),
        audience_rule=AudienceRule.LEDGER,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.OBSERVE: EffectSpec(
        action_kind=ActionKind.OBSERVE,
        allowed_payload_types=("obs.statement", "obs.cosigned"),
        audience_rule=AudienceRule.LEDGER,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=False,
    ),
    ActionKind.DELIVER_SEALED: EffectSpec(
        action_kind=ActionKind.DELIVER_SEALED,
        allowed_payload_types=("access.release",),
        audience_rule=AudienceRule.RECIPIENT,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=True,
    ),
    ActionKind.ATTEST: EffectSpec(
        action_kind=ActionKind.ATTEST,
        allowed_payload_types=("completion.attestation", "rights.utilization_event", "rights.use_receipt"),
        audience_rule=AudienceRule.LEDGER,
        carries_value=False,
        sends_outbound=True,
        requires_pinned_terms=False,
    ),
    ActionKind.TRANSFER: EffectSpec(
        action_kind=ActionKind.TRANSFER,
        allowed_payload_types=("vouch.instruction",),
        audience_rule=AudienceRule.LEDGER,
        carries_value=True,
        sends_outbound=True,
        requires_pinned_terms=False,
    ),
    ActionKind.EXPORT_STATE: EffectSpec(
        action_kind=ActionKind.EXPORT_STATE,
        allowed_payload_types=(),
        audience_rule=AudienceRule.NONE,
        carries_value=False,
        sends_outbound=False,
        requires_pinned_terms=False,
    ),
    ActionKind.DELEGATE: EffectSpec(
        action_kind=ActionKind.DELEGATE,
        allowed_payload_types=(),
        audience_rule=AudienceRule.NONE,
        carries_value=False,
        sends_outbound=False,
        requires_pinned_terms=False,
    ),
    ActionKind.AI_TRAINING: EffectSpec(
        action_kind=ActionKind.AI_TRAINING,
        allowed_payload_types=(),
        audience_rule=AudienceRule.NONE,
        carries_value=False,
        sends_outbound=False,
        requires_pinned_terms=False,
    ),
    ActionKind.REDISTRIBUTE: EffectSpec(
        action_kind=ActionKind.REDISTRIBUTE,
        allowed_payload_types=(),
        audience_rule=AudienceRule.NONE,
        carries_value=False,
        sends_outbound=False,
        requires_pinned_terms=False,
    ),
}

# Optional keys in draft_intent.proposed_params that the gate actively checks per action kind.
# Any optional key outside the kind's allowed set is refused (Finding 30 / Ruling 14).
OPTIONAL_PROPOSED_PARAM_KEYS: frozenset[str] = frozenset(
    {"hold_id", "amount", "evidence_digest", "disposition_digest", "fault_authority_id"}
)
ALLOWED_OPTIONAL_PARAMS_BY_ACTION: Mapping[ActionKind, frozenset[str]] = {
    ActionKind.HOLD_RELEASE: frozenset({"hold_id"}),
    ActionKind.DISPUTE_SUBMIT: frozenset(
        {"hold_id", "amount", "evidence_digest", "disposition_digest", "fault_authority_id"}
    ),
    ActionKind.TRANSFER: frozenset({"amount"}),
}


def effect_spec_for(action_kind: str | ActionKind) -> EffectSpec | None:
    """Return the closed ``EffectSpec`` for ``action_kind``, or ``None`` if unknown."""
    if isinstance(action_kind, ActionKind):
        return EFFECT_SPECS.get(action_kind)
    try:
        kind = ActionKind(action_kind)
    except ValueError:
        return None
    return EFFECT_SPECS.get(kind)


def expected_audience_rule(action_kind: str | ActionKind, payload_type: str) -> AudienceRule | None:
    """Return the required ``AudienceRule`` for ``(action_kind, payload_type)``, or ``None``."""
    spec = effect_spec_for(action_kind)
    if spec is None:
        return None
    return spec.audience_for(payload_type)


def extract_effect_value(
    action_kind: str | ActionKind,
    payload_type: str,
    payload: Mapping[str, Any],
) -> EffectValue:
    """Read ``(asset_id, amount, fee)`` directly from a validated outbound wire record.

    Used identically by ``evaluate`` and ``recheck_gated_send`` so the signer
    never relies on caller-asserted amounts. Raises ``ValueError`` if the
    ``(action_kind, payload_type)`` pair is not in the closed table.
    """
    spec = effect_spec_for(action_kind)
    if spec is None or payload_type not in spec.allowed_payload_types:
        raise ValueError(f"disallowed effect ({action_kind!r}, {payload_type!r})")
    if not spec.carries_value:
        return EffectValue(asset_id=None, amount=0, fee=0)

    if payload_type == "terms":
        asset_id = str(payload["asset_id"])
        holds = payload["holds"]
        base_amount = (
            sum(parse_amount(h["amount"]) for h in holds)
            if holds
            else parse_amount(payload["price"])
        )
        fee_total = sum(parse_amount(f["amount"]) for f in payload["fees"]) + sum(
            parse_amount(r["fee"]) for r in payload["rights_dependencies"]
        )
        return EffectValue(asset_id=asset_id, amount=base_amount, fee=fee_total)

    if payload_type == "vouch.instruction":
        return EffectValue(
            asset_id=str(payload["asset_id"]),
            amount=parse_amount(payload["amount"]),
            fee=0,
        )

    # CONSULT_EXECUTE payloads (rights.use_receipt / completion.attestation) carry
    # no inline currency amount; their monetary exposure is fixed by pinned terms
    # in evaluate() and bounded by action_intent.all_in_asset_limits in recheck_gated_send().
    return EffectValue(asset_id=None, amount=0, fee=0)


def admitted_fault_cost(
    payload_type: str | None,
    payload: Mapping[str, Any] | None,
    principal_id: str | None,
) -> tuple[str, int] | None:
    """Return ``(asset_id, highest cost)`` when ``principal_id`` admits a fault of its own by signing.

    Both parties sign the same disposition, and only the party named at fault
    pays for it. For the other party the record carries no value.
    """
    if payload_type != "dispute.disposition" or payload is None or principal_id is None:
        return None
    if payload.get("fault_authority_id") != principal_id:
        return None
    return str(payload["asset_id"]), parse_amount(payload["max_fault_cost"])


def build_deterministic_effect(
    action_kind: ActionKind,
    draft: Mapping[str, Any],
    pinned_entry: PinnedTermsEntry | None,
) -> tuple[str, dict[str, Any]] | None:
    """Build the canonical outbound record when fully determined by draft + pinned terms.

    Returns ``(payload_type, validated_record)`` for deterministic kinds, or
    ``None`` when the record carries additional caller-supplied fields (checked
    field-by-field instead).
    """
    if pinned_entry is None:
        return None
    validated_terms = validate("terms", dict(pinned_entry.terms))

    if action_kind is ActionKind.PAY_HOLD:
        return "terms", validated_terms

    if action_kind is ActionKind.HOLD_RELEASE:
        holds = validated_terms["holds"]
        if not holds:
            return None
        requested_hold_id = draft["proposed_params"].get("hold_id")
        if requested_hold_id is not None:
            matches = [h for h in holds if h["hold_id"] == requested_hold_id]
            if len(matches) != 1:
                return None
            target = matches[0]
        elif len(holds) == 1:
            target = holds[0]
        else:
            return None
        record = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": validated_terms["asset_id"],
                "exponent": validated_terms["exponent"],
                "hold_id": target["hold_id"],
                "op": "HOLD_RELEASE",
                "amount": target["amount"],
                "basis_digest": target["release_rule_digest"],
            },
        )
        return "vouch.instruction", record

    return None


def _append_unique(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def verify_proposed_effect(
    *,
    action_kind: ActionKind,
    draft: Mapping[str, Any],
    proposed: ProposedEffect | None,
    pinned_entry: PinnedTermsEntry | None,
    validated_terms: Mapping[str, Any] | None,
    term_cid: str | None,
    principal_id: str | None,
    ledger_issuer: str,
) -> tuple[dict[str, Any] | None, bytes | None, str | None, list[ReasonCode]]:
    """Validate ``proposed`` against the closed table, draft, pinned terms, and snapshot.

    Returns ``(validated_payload, canonical_bytes, payload_digest, reasons)``.
    Never reads ``app_terms['body']``.
    """
    reasons: list[ReasonCode] = []
    spec = EFFECT_SPECS.get(action_kind)
    if spec is None:
        return None, None, None, [ReasonCode.UNTYPED_PROPOSAL]

    if not spec.sends_outbound:
        if proposed is not None:
            return None, None, None, [ReasonCode.GRANT_RESTRICTED]
        return None, None, None, []

    if proposed is None or not isinstance(proposed, ProposedEffect):
        return None, None, None, [ReasonCode.UNTYPED_PROPOSAL]

    payload_type = proposed.payload_type
    if not isinstance(payload_type, str) or payload_type not in RECORD_TYPES:
        return None, None, None, [ReasonCode.UNTYPED_PROPOSAL]

    aud_rule = spec.audience_for(payload_type)
    if aud_rule is None:
        return None, None, None, [ReasonCode.GRANT_RESTRICTED]

    # Parse and strictly validate the proposed outbound record.
    try:
        if isinstance(proposed.payload, bytes):
            parsed = loads_strict(proposed.payload, reject_noncanonical=True)
        elif isinstance(proposed.payload, Mapping):
            parsed = dict(proposed.payload)
        else:
            return None, None, None, [ReasonCode.UNTYPED_PROPOSAL]
        validated_payload = validate(payload_type, parsed)
        canonical_bytes = dumps(validated_payload)
        payload_digest = digest_text(record_digest(payload_type, validated_payload))
    except (ValueError, TypeError, SchemaError, CanonicalError):
        return None, None, None, [ReasonCode.UNTYPED_PROPOSAL]

    # Check audience against the closed table's audience rule.
    if aud_rule is AudienceRule.LEDGER:
        if not ledger_issuer or proposed.audience != ledger_issuer:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
    elif aud_rule is AudienceRule.RECIPIENT:
        if proposed.audience != draft["recipient_authority_id"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)

    # For fully determined kinds, build the canonical record and compare bytes directly.
    deterministic = build_deterministic_effect(action_kind, draft, pinned_entry)
    if deterministic is not None:
        expected_type, expected_record = deterministic
        if payload_type != expected_type or canonical_bytes != dumps(expected_record):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return validated_payload, canonical_bytes, payload_digest, reasons

    # Field-by-field cross-checks against draft, pinned terms, and principal.
    _check_effect_fields(
        reasons,
        action_kind=action_kind,
        payload_type=payload_type,
        payload=validated_payload,
        draft=draft,
        pinned_entry=pinned_entry,
        validated_terms=validated_terms,
        term_cid=term_cid,
        principal_id=principal_id,
    )
    return validated_payload, canonical_bytes, payload_digest, reasons


def _check_effect_fields(
    reasons: list[ReasonCode],
    *,
    action_kind: ActionKind,
    payload_type: str,
    payload: Mapping[str, Any],
    draft: Mapping[str, Any],
    pinned_entry: PinnedTermsEntry | None,
    validated_terms: Mapping[str, Any] | None,
    term_cid: str | None,
    principal_id: str | None,
) -> None:
    pp = draft["proposed_params"]

    if payload_type == "route.interest":
        if payload["coarse_scope"] != draft["purpose"]:
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)
        return

    if payload_type == "route.advert":
        if payload["coarse_scope"] != draft["purpose"]:
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)
        if term_cid is not None and isinstance(payload["app_synopsis"], Mapping):
            syn_cid = payload["app_synopsis"].get("term_cid")
            if syn_cid is not None and syn_cid != term_cid:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "commerce.quote":
        if validated_terms is None or term_cid is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        expected_base = (
            sum(parse_amount(h["amount"]) for h in validated_terms["holds"])
            if validated_terms["holds"]
            else parse_amount(validated_terms["price"])
        )
        if (
            payload["term_cid"] != term_cid
            or payload["asset_id"] != validated_terms["asset_id"]
            or payload["exponent"] != validated_terms["exponent"]
            or parse_amount(payload["total"]) != expected_base
            or parse_index(payload["expires_at"]) > parse_index(draft["expires_at"])
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "commerce.acceptance":
        if validated_terms is None or pinned_entry is None or term_cid is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        expected_base = (
            sum(parse_amount(h["amount"]) for h in validated_terms["holds"])
            if validated_terms["holds"]
            else parse_amount(validated_terms["price"])
        )
        expected_all_in = expected_base + pinned_entry.carry_amount
        if (
            payload["asset_id"] != validated_terms["asset_id"]
            or payload["exponent"] != validated_terms["exponent"]
            or parse_amount(payload["max_total"]) != expected_all_in
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pinned_entry.quote_digest is not None and payload["quote_digest"] != pinned_entry.quote_digest:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "vouch.instruction":
        if action_kind is ActionKind.HOLD_RELEASE:
            if validated_terms is None:
                _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
                return
            if payload["op"] != "HOLD_RELEASE":
                _append_unique(reasons, ReasonCode.ACTION_NOT_IN_MANDATE)
            if (
                payload["asset_id"] != validated_terms["asset_id"]
                or payload["exponent"] != validated_terms["exponent"]
            ):
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
            requested_hold = pp.get("hold_id")
            if requested_hold is not None and payload["hold_id"] != requested_hold:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
            matching_holds = [h for h in validated_terms["holds"] if h["hold_id"] == payload["hold_id"]]
            if len(matching_holds) != 1:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
            else:
                line = matching_holds[0]
                if (
                    parse_amount(payload["amount"]) != parse_amount(line["amount"])
                    or payload["basis_digest"] != line["release_rule_digest"]
                ):
                    _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        elif action_kind is ActionKind.TRANSFER:
            requested_amount = pp.get("amount")
            if requested_amount is not None and parse_amount(payload["amount"]) != parse_amount(requested_amount):
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type in ("rights.grant", "rights.license", "royalty_policy"):
        if validated_terms is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
        elif payload_type == "royalty_policy":
            if (payload.get("asset_id"), payload.get("exponent")) != (
                validated_terms["asset_id"], validated_terms["exponent"]
            ):
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        elif payload["resource_digest"] != validated_terms["completion_predicate_digest"]:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if payload_type == "rights.license" and payload["issuer_authority_id"] != principal_id:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        return

    if payload_type == "rights.utilization_event":
        if validated_terms is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
        elif (
            payload["quantity"] != "1"
            or payload["action_kind"] != "CONSULT_EXECUTE"
            or payload["resource_digest"] != validated_terms["completion_predicate_digest"]
            or not any(d["license_digest"] == payload["license_digest"] for d in validated_terms["rights_dependencies"])
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if payload["actor_authority_id"] != draft["recipient_authority_id"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        return

    if payload_type == "rights.use_receipt":
        if validated_terms is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        deps = validated_terms["rights_dependencies"]
        if parse_index(payload["quantity"]) < 1:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if not any(
            d["bom_revision_digest"] == payload["bom_revision_digest"]
            and d["royalty_policy_digest"] == payload["royalty_policy_digest"]
            for d in deps
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "completion.attestation":
        if validated_terms is not None:
            if payload["predicate_digest"] != validated_terms["completion_predicate_digest"]:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if action_kind is ActionKind.ATTEST and principal_id is not None:
            if payload["authority_id"] != principal_id:
                _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        elif action_kind is ActionKind.CONSULT_EXECUTE:
            allowed_auths = {draft["recipient_authority_id"]}
            if principal_id is not None:
                allowed_auths.add(principal_id)
            if payload["authority_id"] not in allowed_auths:
                _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        return

    if payload_type == "dispute.case_intent":
        if validated_terms is None or term_cid is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        if (
            payload["term_cid"] != term_cid
            or payload["asset_id"] != validated_terms["asset_id"]
            or payload["exponent"] != validated_terms["exponent"]
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if principal_id is not None and payload["claimant_authority_id"] != principal_id:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if payload["respondent_authority_id"] != draft["recipient_authority_id"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        if pp.get("hold_id") is not None and payload["hold_id"] != pp["hold_id"]:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("amount") is not None and parse_amount(payload["held_amount"]) != parse_amount(pp["amount"]):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("evidence_digest") is not None and payload["evidence_digest"] != pp["evidence_digest"]:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("fault_authority_id") is not None:  # Only a disposition can say it.
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        matching_holds = [h for h in validated_terms["holds"] if h["hold_id"] == payload["hold_id"]]
        if len(matching_holds) != 1 or parse_amount(payload["held_amount"]) > parse_amount(
            matching_holds[0]["amount"]
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "dispute.evidence":
        if validated_terms is None or term_cid is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        if payload["term_cid"] != term_cid:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if principal_id is not None and payload["submitter_authority_id"] != principal_id:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if pp.get("hold_id") is not None and payload["hold_id"] != pp["hold_id"]:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if not any(h["hold_id"] == payload["hold_id"] for h in validated_terms["holds"]):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("fault_authority_id") is not None:  # Only a disposition can say it.
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        if pp.get("evidence_digest") is not None:
            ev_dig = digest_text(record_digest("dispute.evidence", dict(payload)))
            if ev_dig != pp["evidence_digest"]:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type == "dispute.disposition":
        if validated_terms is None or term_cid is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        if (
            payload["term_cid"] != term_cid
            or payload["asset_id"] != validated_terms["asset_id"]
            or payload["exponent"] != validated_terms["exponent"]
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if principal_id is not None:
            parties = {payload["claimant_authority_id"], payload["respondent_authority_id"]}
            if parties != {principal_id, draft["recipient_authority_id"]}:
                _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        if pp.get("hold_id") is not None and payload["hold_id"] != pp["hold_id"]:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("amount") is not None and parse_amount(payload["held_amount"]) != parse_amount(pp["amount"]):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if pp.get("disposition_digest") is not None:
            disp_dig = digest_text(record_digest("dispute.disposition", dict(payload)))
            if disp_dig != pp["disposition_digest"]:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        # Nobody signs a fault, or drops one, that the draft did not say, and it is the payee's or nobody's.
        fault = payload.get("fault_authority_id")
        if fault != pp.get("fault_authority_id") or (
            fault is not None and (pinned_entry is None or fault != pinned_entry.payee_account_id)
        ):
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        matching_holds = [h for h in validated_terms["holds"] if h["hold_id"] == payload["hold_id"]]
        if len(matching_holds) != 1 or parse_amount(payload["held_amount"]) > parse_amount(
            matching_holds[0]["amount"]
        ):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

    if payload_type in ("obs.statement", "obs.cosigned"):
        stmt = payload["statement"] if payload_type == "obs.cosigned" else payload
        if stmt["role"] != draft["purpose"]:
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)
        if term_cid is not None:
            if stmt["subject_ref"] != term_cid:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
            if "term_cid" in stmt and stmt["term_cid"] != term_cid:
                _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
            if validated_terms is not None and validated_terms["observation_slots"]:
                if stmt["observation_slot"] not in validated_terms["observation_slots"]:
                    _append_unique(reasons, ReasonCode.SLOT_MISMATCH)
        return

    if payload_type == "access.release":
        if term_cid is None or validated_terms is None:
            _append_unique(reasons, ReasonCode.TERMS_NOT_PINNED)
            return
        if payload["order_ref"] != term_cid:
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        if principal_id is not None and payload["sender_authority_id"] != principal_id:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if payload["recipient_authority_id"] != draft["recipient_authority_id"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        if parse_index(payload["valid_interval"]["expires_at"]) > parse_index(draft["expires_at"]):
            _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
        return

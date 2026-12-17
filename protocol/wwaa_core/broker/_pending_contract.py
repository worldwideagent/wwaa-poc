"""Pending contract extensions needed by ``wwaa_core.broker``.

This module holds data structures and forward-compatible validators for fields
being frozen in package 0B's ``wwaa_core.types``. Do not edit frozen contract
files directly; each item here is listed under CHANGE REQUESTS in the GATE
report.

Items:
1. ``signed.context.mandate_digest``: Ruling 14 requires the signed context on
   every gated send to bind the leaf mandate's digest. Package 0B is freezing
   this field on its branch; ``validate_signed_context_with_mandate`` delegates
   directly to ``validate("signed.context", ...)`` once present and validates
   it additively until then.
2. ``action_intent.effect_payload_type`` and ``action_intent.effect_payload_digest``:
   Ruling 14 requires ``action_intent`` to name the exact outbound record type
   and digest approved by the gate. ``validate_action_intent_with_effect`` and
   ``action_intent_digest_with_effect`` delegate to ``validate("action_intent", ...)``
   and ``record_digest`` once 0B freezes them, and hash the full canonical body
   under ``wwaa-poc/v1/action_intent`` until then.
3. ``PinnedTermsEntry``: pairs a validated ``terms`` wire record with its
   ledger expiry epoch, integer carry buffer, attested bond payee
   (``payee_account_id``, Finding 9 / Ruling 14), optional ``quote_digest``,
   and any consented quote digests bound to consult-only modules.
4. ``RightsGrant``, ``SignerKeyRecord``, ``StatelessSignRequest``: companion
   dataclasses kept compatible with existing callers.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wwaa_core.dst import (
    FIXTURE_ASSET_ID,
    RECORD_TYPES,
    digest_text,
    object_digest,
    parse_digest_text,
)
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.types import REGISTRY, SchemaError, record_digest, validate
from wwaa_core.types.signing import KeyRole, SignerOp


def _record_has_field(type_id: str, field_name: str) -> bool:
    rec = REGISTRY.get(type_id)
    if rec is None:
        return False
    return any(f.name == field_name for f in rec.fields)


def validate_signed_context_with_mandate(
    obj: Mapping[str, Any],
    *,
    require_mandate_digest: bool = True,
) -> dict[str, Any]:
    """Validate ``signed.context`` including pending field ``mandate_digest``."""
    raw = dict(obj)
    if _record_has_field("signed.context", "mandate_digest"):
        validated = validate("signed.context", raw)
        if require_mandate_digest and not validated.get("mandate_digest"):
            raise SchemaError("signed.context.mandate_digest", "mandate_digest is required")
        return validated

    has_md = "mandate_digest" in raw
    md_val = raw.pop("mandate_digest", None)
    validated = validate("signed.context", raw)
    if require_mandate_digest and md_val is None:
        raise SchemaError("signed.context.mandate_digest", "mandate_digest is required")
    if has_md or md_val is not None:
        if not isinstance(md_val, str):
            raise SchemaError("signed.context.mandate_digest", "expected an s512 digest")
        try:
            parse_digest_text(md_val)
        except ValueError as exc:
            raise SchemaError("signed.context.mandate_digest", str(exc)) from exc
        validated["mandate_digest"] = md_val
    return validated


def validate_action_intent_with_effect(
    obj: Mapping[str, Any],
    *,
    require_effect_binding: bool = True,
) -> dict[str, Any]:
    """Validate ``action_intent`` including pending ``effect_payload_type`` and ``effect_payload_digest``."""
    raw = dict(obj)
    if _record_has_field("action_intent", "effect_payload_type") and _record_has_field(
        "action_intent", "effect_payload_digest"
    ):
        validated = validate("action_intent", raw)
        if require_effect_binding:
            if not validated.get("effect_payload_type") or not validated.get("effect_payload_digest"):
                raise SchemaError(
                    "action_intent",
                    "effect_payload_type and effect_payload_digest are required",
                )
        return validated

    has_type = "effect_payload_type" in raw
    has_digest = "effect_payload_digest" in raw
    eff_type = raw.pop("effect_payload_type", None)
    eff_digest = raw.pop("effect_payload_digest", None)
    validated = validate("action_intent", raw)

    if require_effect_binding and (eff_type is None or eff_digest is None):
        raise SchemaError(
            "action_intent",
            "effect_payload_type and effect_payload_digest are required",
        )
    if has_type or eff_type is not None:
        if not isinstance(eff_type, str) or eff_type not in RECORD_TYPES:
            raise SchemaError("action_intent.effect_payload_type", "unknown record type")
        validated["effect_payload_type"] = eff_type
    if has_digest or eff_digest is not None:
        if not isinstance(eff_digest, str):
            raise SchemaError("action_intent.effect_payload_digest", "expected an s512 digest")
        try:
            parse_digest_text(eff_digest)
        except ValueError as exc:
            raise SchemaError("action_intent.effect_payload_digest", str(exc)) from exc
        validated["effect_payload_digest"] = eff_digest
    return validated


def action_intent_digest_with_effect(obj: Mapping[str, Any]) -> str:
    """Compute ``s512:...`` digest of an ``action_intent`` including its effect-binding fields."""
    validated = validate_action_intent_with_effect(obj, require_effect_binding=False)
    if _record_has_field("action_intent", "effect_payload_type") and _record_has_field(
        "action_intent", "effect_payload_digest"
    ):
        return digest_text(record_digest("action_intent", validated))
    return digest_text(object_digest("action_intent", validated))


@dataclass(frozen=True)
class RightsGrant:
    """Rights grant policy for a resource or module (mirrors ``rights.grant``).

    Follows WWAA v5.3 RGT-004/007/012 (pp.107-110):
    - ``AI_TRAINING`` and ``REDISTRIBUTE`` default to denied unless explicitly
      present in ``allowed_actions`` and absent from ``denied_actions``.
    - A ``consult_only`` module requires an explicit consented quote digest
      bound in the pinned terms or grant before it may be cited or executed.
    """

    resource_digest: str
    allowed_actions: frozenset[str] = frozenset()
    denied_actions: frozenset[str] = frozenset({"AI_TRAINING", "REDISTRIBUTE"})
    consult_only: bool = False
    requires_consented_quote: bool = False
    consented_quote_digest: str | None = None


@dataclass(frozen=True)
class PinnedTermsEntry:
    """A pinned ``terms`` record paired with its expiry epoch, carry buffer, and bond payee.

    The gate validates ``terms`` against ``wwaa_core.types`` and inspects ONLY
    typed protocol fields (``asset_id``, ``price``, ``fees``, ``holds``,
    ``rights_dependencies``). It never reads ``terms['app_terms']['body']``.
    ``expires_at`` is a ledger logical clock epoch (hours), never a ``policy_epoch``.
    ``payee_account_id`` is the payee fixed by the attested bond whose terms digest
    equals ``terms['bond_ref']`` (Finding 9 / Ruling 14).
    """

    terms: Mapping[str, Any]
    expires_at: int | None = None
    carry_amount: int = 0
    consented_quote_digests: frozenset[str] = frozenset()
    payee_account_id: str | None = None
    quote_digest: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.carry_amount, bool) or not isinstance(self.carry_amount, int) or self.carry_amount < 0:
            raise ValueError("carry_amount must be a non-negative integer")
        if self.expires_at is not None and (
            isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int) or self.expires_at < 0
        ):
            raise ValueError("expires_at must be a non-negative integer or None")
        if self.payee_account_id is not None and (
            not isinstance(self.payee_account_id, str) or not self.payee_account_id
        ):
            raise ValueError("payee_account_id must be a non-empty string or None")


@dataclass(frozen=True)
class SignerKeyRecord:
    """Enrolled key record paired with its role and socket operation allow-list."""

    key_record: Mapping[str, Any]
    role: KeyRole
    allowed_ops: frozenset[SignerOp] | None = None


@dataclass(frozen=True)
class StatelessSignRequest:
    """A ``signer.request`` paired with stateless evidence for ``recheck_stateless``.

    Epoch separation:
    - ``ledger_epoch`` (alias ``current_epoch``): ledger logical clock (hours),
      compared only with validity windows and mandate expiries.
    - ``policy_epoch``: optional account policy counter, compared only with
      signed-context ``policy_epoch`` fields.
    """

    request: Mapping[str, Any] | bytes
    ledger_epoch: int | None = None
    current_epoch: int | None = None
    policy_epoch: int | None = None
    payload_type: str | None = None
    payload_body: Mapping[str, Any] | bytes | None = None
    mandate_chain: Sequence[SignedMandate] | None = None
    public_keys: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    cold_root_key_id: str | None = None
    amount: int | None = None
    fee_amount: int | None = None
    asset_id: str = FIXTURE_ASSET_ID
    action_kind: str | None = None
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None

"""Strict canonical verification and typed view-model construction for approval cards.

Design lineage and honesty note:
- Spec CLI-008 / CLI-011 / CLI-012 (pp.367-368) and Appendix G §G.4: the owner
  console fetches canonical bytes by digest, recomputes the SHAKE256-512 object
  digest, validates the strict wire schema, rejects any digest or field
  mismatch, and renders ONLY typed, validated fields.
- Spec CLI-010 and Appendix G §G.4: bidirectional control characters and C0/C1
  control sequences are escaped for display (and every text value renders
  inside ``<bdi>``), while the signed canonical bytes remain untouched.
- Free text from applications (including ``untrusted_app_label`` and any URL
  query parameters) is NEVER placed on the approval card.
"""

from __future__ import annotations

import base64
import binascii
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_amount, parse_index
from wwaa_core.dst import (
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    digest,
    digest_text,
    parse_digest_text,
    tag_for,
)
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import (
    CHILD_SIGN_SUITE,
    DEFAULT_DENIED_RIGHTS_ACTIONS,
    key_id_for_record,
    keyset_commitment,
    keyset_with_new_key,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignerOp, SignPurpose

from wwaa_services.agent_node.mesh_contract import ApprovalRequestCardResponse
from wwaa_services.owner_console.directory import GenesisDirectory

# Unicode bidirectional formatting controls (RFC 9839 / CLI-010 Trojan Source defense).
_BIDI_CONTROLS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

KIND_TITLES: dict[str, str] = {
    "MANDATE_ISSUE": "Issue Root Mandate",
    "PROMOTION_APPROVAL": "Approve SPINE Promotion",
    "CLIENT_REBIND": "Rebind Owner Client & Writer Fence",
    "EPOCH_BUMP": "Replace the Working Key",
    "ACTION_APPROVAL": "Approve Exact Action Intent",
}

ASSET_EXPONENTS: dict[str, int] = {
    FIXTURE_ASSET_ID: FIXTURE_ASSET_EXPONENT,
}


class _ClockUnavailableType:
    """Explicit named sentinel passed when the ledger logical clock is unreachable.

    Passing ``CLOCK_UNAVAILABLE`` explicitly opts out of logical-epoch expiry
    comparison and forces ``VerifiedApprovalCard.clock_unavailable = True``
    (``can_approve = False``), so callers can never skip the expiry check via a
    default or bare ``None``.
    """

    def __repr__(self) -> str:
        return "CLOCK_UNAVAILABLE"


CLOCK_UNAVAILABLE = _ClockUnavailableType()

# Mapping from approval kind to the cold-device operation and signed-context purpose.
KIND_SIGNING_SPEC: dict[str, tuple[SignerOp, SignPurpose, str]] = {
    "MANDATE_ISSUE": (SignerOp.SIGN_ROOT_MANDATE, SignPurpose.ROOT_MANDATE, "auth.mandate"),
    "PROMOTION_APPROVAL": (SignerOp.SIGN_APPROVAL, SignPurpose.APPROVAL, "spine.owner_approval"),
    "CLIENT_REBIND": (SignerOp.SIGN_POLICY_UPDATE, SignPurpose.POLICY_UPDATE, "client.rebind"),
    "EPOCH_BUMP": (SignerOp.SIGN_POLICY_UPDATE, SignPurpose.POLICY_UPDATE, "auth.policy_update"),
    "ACTION_APPROVAL": (SignerOp.SIGN_APPROVAL, SignPurpose.APPROVAL, "spine.owner_approval"),
}


class CardVerificationError(ValueError):
    """Raised when fetched approval bytes fail canonical, digest, or schema checks."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: ReasonCode,
        status_code: int = 422,
    ) -> None:
        self.reason_code = reason_code
        self.status_code = status_code
        super().__init__(message)


def sanitize_display_text(value: str) -> tuple[str, bool]:
    """Escape control, bidi, and non-ASCII characters for safe terminal/HTML display.

    Returns ``(safe_text, had_escaped_chars)``. Signed canonical bytes are never
    modified by this function.
    """
    out: list[str] = []
    escaped = False
    for ch in value:
        cp = ord(ch)
        if cp in _BIDI_CONTROLS or cp < 0x20 or 0x7F <= cp <= 0x9F:
            out.append(f"\\u{cp:04x}")
            escaped = True
        elif cp > 0x7E or unicodedata.category(ch).startswith("C"):
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
            escaped = True
        else:
            out.append(ch)
    return "".join(out), escaped


def format_exact_amount(raw_units: str, exponent: int) -> str:
    """Format an exact integer amount string without float conversion or rounding."""
    parse_amount(raw_units)
    if not isinstance(exponent, int) or isinstance(exponent, bool) or not 0 <= exponent <= 18:
        raise ValueError(f"exponent must be an integer in 0..18, got {exponent!r}")
    if exponent == 0:
        return raw_units
    padded = raw_units.rjust(exponent + 1, "0")
    whole = padded[:-exponent]
    fraction = padded[-exponent:]
    return f"{whole}.{fraction}"


def format_fingerprint(digest_value: str | None) -> str:
    """Format an ``s512:`` digest into a readable grouped short fingerprint."""
    if not digest_value:
        return "none"
    if digest_value.startswith("s512:") and len(digest_value) >= 21:
        body = digest_value[5:]
        return f"s512:{body[0:4]} {body[4:8]} {body[8:12]} {body[12:16]} .. {body[-8:-4]} {body[-4:]}"
    cleaned, _ = sanitize_display_text(digest_value)
    return cleaned


@dataclass(frozen=True, slots=True)
class AmountView:
    """Exact integer amount row rendered without rounding on the approval card."""

    category: str
    asset_id: str
    exponent: int
    raw_units: str
    exact_decimal: str


@dataclass(frozen=True, slots=True)
class KeyFingerprintView:
    """One key or commitment fingerprint shown on the approval card."""

    role: str
    full_digest: str
    fingerprint: str


@dataclass(frozen=True, slots=True)
class PolicyTransitionView:
    """Typed old/new epoch and key-id view for ``EPOCH_BUMP`` and ``CLIENT_REBIND``."""

    old_policy_epoch: str
    new_policy_epoch: str
    old_delegate_key_ids: tuple[str, ...]
    new_delegate_key_id: str | None
    active_policy_root: str | None
    keyset_commitment: str | None
    writer_fence: str | None
    predecessor_update_digest: str | None
    in_force: bool = False


@dataclass(frozen=True, slots=True)
class PromotionView:
    """Only details committed by the signed target revision digest."""

    source_revision_digest: str
    target_object_id: str
    target_spine_class: str
    purpose: str
    expected_head_digest: str | None
    publisher: str | None = None
    procedure_digest: str | None = None
    bom_revision_digest: str | None = None


@dataclass(frozen=True, slots=True)
class FaultView:
    """The fault that an owner admits by approving, read from the disposition that the intent binds."""

    hold_id: str
    case_id: str
    claimant: str
    disputed_amount: str
    returned_amount: str
    highest_cost: str


@dataclass(frozen=True, slots=True)
class VerifiedApprovalCard:
    """Validated approval card built strictly from verified canonical node bytes."""

    approval_request_digest: str
    kind: str
    kind_title: str
    account_id: str
    owner_petname: str | None
    node_id: str
    node_endpoint: str | None
    status: str
    subject_digest: str
    canonical_payload_digest: str
    canonical_payload_type: str
    canonical_payload: dict[str, Any]
    canonical_json: str
    signed_record_type: str
    signed_record: dict[str, Any]
    cold_op: SignerOp
    sign_purpose: SignPurpose
    key_fingerprints: tuple[KeyFingerprintView, ...]
    actions_granted: tuple[str, ...]
    denied_rights_actions: tuple[str, ...]
    amounts: tuple[AmountView, ...]
    term_cid: str | None
    expires_at_epoch: str
    current_epoch: str | None
    remaining_hours: int | None
    window_hours: str | None
    is_expired: bool
    clock_unavailable: bool
    mandate_id: str | None
    delegate_id: str | None
    budget_authority_id: str | None
    recipient_rules: tuple[str, ...]
    purpose_rules: tuple[str, ...]
    data_scope: tuple[str, ...]
    policy_transition: PolicyTransitionView | None
    promotion: PromotionView | None
    fault: FaultView | None = None
    new_keyset: dict[str, Any] | None = None
    new_keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    non_ascii_warning: bool = False

    @property
    def can_approve(self) -> bool:
        """True only when pending, unexpired, and verified against the logical clock."""
        return self.status == "PENDING" and not self.is_expired and not self.clock_unavailable

    @property
    def signed_payload_digest(self) -> str:
        """Digest of the exact record passed to the cold device for signing.

        Equals ``canonical_payload_digest`` for ``MANDATE_ISSUE``, ``EPOCH_BUMP``,
        ``CLIENT_REBIND`` and ``PROMOTION_APPROVAL``; for ``ACTION_APPROVAL``, whose
        payload is the ``action_intent`` itself, it is the digest of the
        wrapping ``spine.owner_approval`` record.
        """
        if (
            self.signed_record_type == self.canonical_payload_type
            and self.signed_record == self.canonical_payload
        ):
            return self.canonical_payload_digest
        return digest_text(record_digest(self.signed_record_type, self.signed_record))


def _resolve_payload_type(kind: str, parsed: Mapping[str, Any]) -> str:
    schema = parsed.get("schema")
    if not isinstance(schema, str):
        raise CardVerificationError(
            "canonical payload is missing a string schema field",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        )
    if kind == "MANDATE_ISSUE":
        if schema != "wwaa-poc/auth.mandate/1":
            raise CardVerificationError(
                f"MANDATE_ISSUE requires auth.mandate, got {schema!r}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return "auth.mandate"
    if kind == "EPOCH_BUMP":
        if schema != "wwaa-poc/auth.policy_update/1":
            raise CardVerificationError(
                f"EPOCH_BUMP requires auth.policy_update, got {schema!r}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return "auth.policy_update"
    if kind == "CLIENT_REBIND":
        if schema != "wwaa-poc/client.rebind/1":
            raise CardVerificationError(
                f"CLIENT_REBIND requires client.rebind, got {schema!r}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return "client.rebind"
    if kind == "PROMOTION_APPROVAL":
        if schema != "wwaa-poc/spine.owner_approval/1":
            raise CardVerificationError(
                f"PROMOTION_APPROVAL requires spine.owner_approval, got {schema!r}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return "spine.owner_approval"
    if kind == "ACTION_APPROVAL":
        # A bare digest would tell the owner nothing about what the signature allows.
        if schema != "wwaa-poc/action_intent/1":
            raise CardVerificationError(
                f"ACTION_APPROVAL requires the action_intent itself, got {schema!r}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return "action_intent"
    raise CardVerificationError(
        f"unsupported approval kind {kind!r}",
        reason_code=ReasonCode.UNTYPED_PROPOSAL,
    )


def _lookup_exponent(asset_id: str, hint_map: Mapping[str, int]) -> int:
    if asset_id in ASSET_EXPONENTS:
        expected = ASSET_EXPONENTS[asset_id]
        if asset_id in hint_map and hint_map[asset_id] != expected:
            raise CardVerificationError(
                f"exponent mismatch for {asset_id}: expected {expected}, got {hint_map[asset_id]}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return expected
    raise CardVerificationError(
        f"unregistered asset_id {asset_id!r} has no verified exponent in protocol registry",
        reason_code=ReasonCode.UNTYPED_PROPOSAL,
    )


def _cross_check_limits(
    payload_limits: list[dict[str, Any]],
    card_limits: list[Any] | None,
    category: str,
) -> list[AmountView]:
    hint_map: dict[str, int] = {}
    if card_limits is not None:
        if len(card_limits) != len(payload_limits):
            raise CardVerificationError(
                f"{category} count mismatch between card summary and canonical bytes",
                reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            )
        for p_item, c_item in zip(payload_limits, card_limits, strict=True):
            if p_item["asset_id"] != c_item.asset_id or p_item["max_amount"] != c_item.max_amount:
                raise CardVerificationError(
                    f"{category} value mismatch between card summary and canonical bytes",
                    reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                )
            hint_map[c_item.asset_id] = int(c_item.exponent)

    views: list[AmountView] = []
    for p_item in payload_limits:
        asset_id = str(p_item["asset_id"])
        raw_units = str(p_item["max_amount"])
        exponent = _lookup_exponent(asset_id, hint_map)
        views.append(
            AmountView(
                category=category,
                asset_id=asset_id,
                exponent=exponent,
                raw_units=raw_units,
                exact_decimal=format_exact_amount(raw_units, exponent),
            )
        )
    return views


def _reject_foreign_summaries(resp: ApprovalRequestCardResponse) -> None:
    """Refuse any node summary block that does not match ``resp.kind``."""
    if resp.kind != "PROMOTION_APPROVAL" and (
        resp.promotion_target is not None or resp.promotion_payload is not None
    ):
        raise CardVerificationError(
            "unexpected promotion evidence", reason_code=ReasonCode.UNTYPED_PROPOSAL
        )
    allowed_by_kind: dict[str, str | None] = {
        "MANDATE_ISSUE": "mandate_card",
        "PROMOTION_APPROVAL": "promotion_card",
        "EPOCH_BUMP": "policy_card",
        "CLIENT_REBIND": "policy_card",
        "ACTION_APPROVAL": "action_card",
    }
    allowed = allowed_by_kind.get(resp.kind)
    for field_name in ("mandate_card", "promotion_card", "policy_card", "action_card"):
        if field_name != allowed and getattr(resp, field_name) is not None:
            raise CardVerificationError(
                f"{resp.kind} response must not carry unbound summary {field_name}",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )


def _verify_mandate_card(
    resp: ApprovalRequestCardResponse,
    payload: Mapping[str, Any],
) -> None:
    if payload["principal_id"] != resp.account_id:
        raise CardVerificationError(
            "mandate principal_id does not match response account_id",
            reason_code=ReasonCode.PRINCIPAL_MISMATCH,
        )
    if payload["expires_at"] != resp.expires_at:
        raise CardVerificationError(
            "mandate expires_at does not match response expires_at",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    mc = resp.mandate_card
    if mc is None:
        return
    expected_denied = set(DEFAULT_DENIED_RIGHTS_ACTIONS) - set(payload["allowed_actions"])
    if (
        mc.mandate_id != payload["mandate_id"]
        or mc.delegate_id != payload["delegate_id"]
        or mc.policy_digest != payload["policy_digest"]
        or [a.value for a in mc.allowed_actions] != list(payload["allowed_actions"])
        or {a.value for a in mc.denied_rights_actions} != expected_denied
        or list(mc.recipient_rules) != list(payload["recipient_rules"])
        or list(mc.purpose_rules) != list(payload["purpose_rules"])
        or list(mc.data_scope) != list(payload["data_scope"])
        or mc.budget_authority_id != payload["budget_authority_id"]
        or mc.window_epochs != payload["budget_window_and_refund_rule"]["window_epochs"]
        or mc.expires_at != payload["expires_at"]
    ):
        raise CardVerificationError(
            "mandate_card summary does not match canonical auth.mandate bytes",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )


def _verify_policy_card(
    resp: ApprovalRequestCardResponse,
    record_type: str,
    payload: Mapping[str, Any],
) -> None:
    if payload["account_id"] != resp.account_id:
        raise CardVerificationError(
            f"{record_type} account_id does not match response account_id",
            reason_code=ReasonCode.PRINCIPAL_MISMATCH,
        )
    pc = resp.policy_card
    if pc is None:
        return
    if (
        pc.expected_policy_epoch != payload["expected_policy_epoch"]
        or pc.policy_epoch != payload["policy_epoch"]
        or pc.predecessor_update_digest != payload["predecessor_update_digest"]
    ):
        raise CardVerificationError(
            "policy_card epoch transition does not match canonical bytes",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if record_type == "auth.policy_update":
        if pc.writer_fence is not None:
            raise CardVerificationError(
                "EPOCH_BUMP policy_card carries an unbound writer_fence "
                "not present in verified auth.policy_update bytes",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        if (
            pc.active_policy_root is not None
            and pc.active_policy_root != payload["active_policy_root"]
        ) or (
            pc.keyset_commitment is not None
            and pc.keyset_commitment != payload["keyset_commitment"]
        ):
            raise CardVerificationError(
                "policy_card commitments do not match canonical auth.policy_update bytes",
                reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            )
    elif record_type == "client.rebind":
        if pc.active_policy_root is not None or pc.keyset_commitment is not None:
            raise CardVerificationError(
                "CLIENT_REBIND policy_card carries unbound active_policy_root or keyset_commitment "
                "not present in verified client.rebind bytes",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        if (
            pc.new_delegate_key_id is not None
            and pc.new_delegate_key_id != payload["new_delegate_key_id"]
        ) or (
            pc.writer_fence is not None
            and pc.writer_fence != payload["writer_fence"]
        ):
            raise CardVerificationError(
                "policy_card rebind fields do not match canonical client.rebind bytes",
                reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            )


def _verify_key_change(
    resp: ApprovalRequestCardResponse,
    payload: Mapping[str, Any],
    current_keyset: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Return the keyset that the owner would sign for, the new key id and its record.

    The update holds only the commitment of the new keyset. The keyset is derived here from the
    ledger's present one and the key that the node names, so nothing else can change with it.
    """
    record = resp.policy_card.new_delegate_key if resp.policy_card is not None else None
    if current_keyset is None or record is None:
        raise CardVerificationError(
            "the new keyset cannot be derived without the ledger's present keyset and the new key",
            reason_code=ReasonCode.KEY_NOT_IN_KEYSET,
        )
    try:
        key_id = key_id_for_record(record)
        derived = keyset_with_new_key(current_keyset, key_id)
        in_force = keyset_commitment(current_keyset) == payload["keyset_commitment"]
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise CardVerificationError(
            f"the new key or the present keyset is invalid: {exc}", reason_code=ReasonCode.KEY_NOT_IN_KEYSET
        ) from exc
    if in_force and current_keyset["delegate_key_ids"] == [key_id]:
        # The ledger has the change already. Only the node has not confirmed it.
        return dict(current_keyset), key_id, dict(record)
    old_ids = {*current_keyset["delegate_key_ids"], *current_keyset["adjudicator_key_ids"],
               current_keyset["kem_key_id"], current_keyset["cold_root_key_id"]}
    if key_id in old_ids or record["suite_id"] != CHILD_SIGN_SUITE:
        raise CardVerificationError(
            "the node names no new signing key", reason_code=ReasonCode.KEY_NOT_IN_KEYSET
        )
    if (
        keyset_commitment(derived) != payload["keyset_commitment"]
        or derived["policy_epoch"] != payload["policy_epoch"]
        or resp.policy_card.new_delegate_key_id != key_id
    ):
        raise CardVerificationError(
            "the update changes more than the working key, or was made for another keyset",
            reason_code=ReasonCode.KEY_NOT_IN_KEYSET,
        )
    return derived, key_id, dict(record)


def _verify_fault(intent: Mapping[str, Any], disposition: Mapping[str, Any] | None) -> FaultView | None:
    """Check the disposition that an intent binds, and return the fault that signing it admits.

    The page may show only what the signature covers. The intent names the digest of the
    disposition, so the node must supply the record itself, and its highest cost must be
    the one amount that the intent allows.
    """
    if intent.get("effect_payload_type") != "dispute.disposition":
        if disposition is not None:
            raise CardVerificationError(
                "action_card carries a disposition that the action_intent does not bind",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        return None
    if disposition is None:
        raise CardVerificationError(
            "the action_intent binds a disposition, and the node did not supply it",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        )
    try:
        record = validate("dispute.disposition", dict(disposition))
    except (SchemaError, CanonicalError, ValueError, TypeError) as exc:
        raise CardVerificationError(
            f"the supplied disposition is not valid: {exc}", reason_code=ReasonCode.UNTYPED_PROPOSAL
        ) from exc
    if digest_text(record_digest("dispute.disposition", record)) != intent["effect_payload_digest"]:
        raise CardVerificationError(
            "the supplied disposition is not the one that the action_intent binds",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if (
        record.get("fault_authority_id") != intent["principal_id"]
        or record["respondent_authority_id"] != intent["principal_id"]
        or record["claimant_authority_id"] != intent["recipient_authority_id"]
        or record["term_cid"] != intent["term_cid"]
    ):
        raise CardVerificationError(
            "the disposition does not name a fault of this owner towards this party under these terms",
            reason_code=ReasonCode.PRINCIPAL_MISMATCH,
        )
    if record["awards"] or record["case_cost"] != "0" or record["release_amount"] != record["held_amount"]:
        raise CardVerificationError(
            "the page can show only a fault that returns the whole disputed amount",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        )
    if intent["all_in_asset_limits"] != [
        {"asset_id": record["asset_id"], "max_amount": record["max_fault_cost"]}
    ]:
        raise CardVerificationError(
            "the highest cost in the disposition is not the amount in the action_intent",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    exponent = _lookup_exponent(record["asset_id"], {record["asset_id"]: int(record["exponent"])})
    return FaultView(
        hold_id=record["hold_id"],
        case_id=record["case_id"],
        claimant=record["claimant_authority_id"],
        disputed_amount=format_exact_amount(record["held_amount"], exponent),
        returned_amount=format_exact_amount(record["release_amount"], exponent),
        highest_cost=format_exact_amount(record["max_fault_cost"], exponent),
    )


def _verify_owner_approval_payload(
    resp: ApprovalRequestCardResponse,
    payload: Mapping[str, Any],
) -> None:
    if payload["kind"] != resp.kind:
        raise CardVerificationError(
            "spine.owner_approval kind does not match response kind",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if payload["account_id"] != resp.account_id:
        raise CardVerificationError(
            "spine.owner_approval account_id does not match response account_id",
            reason_code=ReasonCode.PRINCIPAL_MISMATCH,
        )
    if payload["node_id"] != resp.node_id:
        raise CardVerificationError(
            "spine.owner_approval node_id does not match response node_id",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if payload["expires_at"] != resp.expires_at:
        raise CardVerificationError(
            "spine.owner_approval expires_at does not match response expires_at",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if payload["subject_digest"] != resp.subject_digest:
        raise CardVerificationError(
            "spine.owner_approval subject_digest does not match response subject_digest",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )


def _promotion_view(resp: ApprovalRequestCardResponse) -> PromotionView | None:
    """Verify the preimage of the signed target and, for published procedures, its BOM."""
    if resp.promotion_target is None and resp.promotion_payload is None:
        return None  # Older requests commit only the digest. Never guess a target class.
    try:
        header = validate("spine.revision", resp.promotion_target)
        if (
            digest_text(record_digest("spine.revision", header)) != resp.subject_digest
            or header["spine_class"] == "EPISODES"
            or header["source_episode_digest"] is None
        ):
            raise ValueError("invalid promotion target")
        payload = resp.promotion_payload
        procedure_digest = publisher = bom_digest = None
        if header["purpose"] == "rights:module-procedure":
            if payload is None or header["spine_class"] != "PROCEDURES":
                raise ValueError("missing published procedure")
            procedure = validate("module.procedure", payload["procedure"])
            bom = validate("spine.bom", payload["bom"])
            procedure_digest = digest_text(record_digest("module.procedure", procedure))
            bom_digest = digest_text(record_digest("spine.bom", bom))
            publisher = procedure["publisher_authority_id"]
            if (
                digest_text(digest(tag_for("spine.payload"), dumps(payload))) != header["payload_digest"]
                or procedure_digest != payload["procedure_digest"]
                or procedure["procedure_id"] != header["object_id"]
                or procedure["bom_revision_digest"] != bom_digest
                or bom["tenant"] != publisher
                or bom["artifact"]["object_id"] != header["object_id"]
                or bom["artifact"]["digest"] != procedure["code_digest"]
                or digest_text(digest(tag_for("app_schema"), dumps(payload["content"]))) != procedure["code_digest"]
            ):
                raise ValueError("published procedure does not match its target or BOM")
        elif payload is not None:
            raise ValueError("unexpected promotion payload")
    except (CanonicalError, SchemaError, TypeError, KeyError, ValueError) as exc:
        raise CardVerificationError(
            "promotion evidence does not match the verified approval",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        ) from exc
    return PromotionView(
        target_object_id=header["object_id"],
        target_spine_class=header["spine_class"],
        purpose=header["purpose"],
        expected_head_digest=header["supersedes"],
        source_revision_digest=header["source_episode_digest"],
        publisher=publisher,
        procedure_digest=procedure_digest,
        bom_revision_digest=bom_digest,
    )


def verify_and_build_card(
    resp: ApprovalRequestCardResponse,
    *,
    expected_request_digest: str,
    directory: GenesisDirectory,
    current_epoch: int | _ClockUnavailableType,
    cold_root_key_id: str,
    answering_node_id: str,
    active_delegate_key_ids: tuple[str, ...] = (),
    current_keyset: Mapping[str, Any] | None = None,
    resolved_status: str | None = None,
) -> VerifiedApprovalCard:
    """Verify fetched node bytes and build a strictly typed ``VerifiedApprovalCard``.

    Every check-bearing parameter is required with no fail-open default:
    - ``answering_node_id``: required non-empty node id; enforces
      ``resp.node_id == answering_node_id`` (omitting it previously skipped the
      answering-node check).
    - ``cold_root_key_id``: required ``s512:`` key digest; enforces presence of
      the verified owner cold-root fingerprint row, consistency with the
      genesis directory's pinned cold root (when present), and
      ``attenuation.issuer_key_id == cold_root_key_id`` on ``MANDATE_ISSUE``.
    - ``current_epoch``: required non-negative integer ledger epoch, OR the
      explicit named sentinel ``CLOCK_UNAVAILABLE`` (bare ``None`` is rejected).
      Passing ``CLOCK_UNAVAILABLE`` is used by ``OwnerConsoleService.fetch_verified_card``
      when rendering a fail-closed read-only card while the ledger clock is
      unreachable; it forces ``clock_unavailable=True`` and ``can_approve=False``.

    Refuses on any digest mismatch (including recomputed request digest),
    non-canonical encoding, schema error, answering-node mismatch, or unbound
    card-summary field. Ignores ``resp.untrusted_app_label`` completely.
    """
    if not isinstance(answering_node_id, str) or not answering_node_id.strip():
        raise TypeError("answering_node_id must be a non-empty node identifier string")
    if not isinstance(cold_root_key_id, str) or not cold_root_key_id.strip():
        raise TypeError("cold_root_key_id must be a non-empty s512 key digest string")
    if current_epoch is not CLOCK_UNAVAILABLE and (
        type(current_epoch) is not int or current_epoch < 0
    ):
        raise TypeError("current_epoch must be a non-negative int or CLOCK_UNAVAILABLE")

    try:
        parse_digest_text(cold_root_key_id)
    except Exception as exc:
        raise CardVerificationError(
            f"invalid cold_root_key_id: {exc}",
            reason_code=ReasonCode.KEY_NOT_IN_KEYSET,
        ) from exc

    try:
        parse_digest_text(expected_request_digest)
    except Exception as exc:
        raise CardVerificationError(
            f"invalid approval_request_digest: {exc}",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
            status_code=400,
        ) from exc

    if resp.approval_request_digest != expected_request_digest:
        raise CardVerificationError(
            "node returned a different approval_request_digest than requested",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )

    if resp.node_id != answering_node_id:
        raise CardVerificationError(
            f"response node_id {resp.node_id!r} does not match answering node {answering_node_id!r}",
            reason_code=ReasonCode.PRINCIPAL_MISMATCH,
            status_code=403,
        )

    _reject_foreign_summaries(resp)

    try:
        raw_bytes = base64.b64decode(resp.canonical_payload_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise CardVerificationError(
            f"canonical_payload_b64 is not valid base64: {exc}",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        ) from exc

    try:
        parsed = loads_strict(raw_bytes, reject_noncanonical=True)
    except CanonicalError as exc:
        raise CardVerificationError(
            f"canonical payload failed strict RFC 8785 parse: {exc}",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        ) from exc
    if not isinstance(parsed, dict):
        raise CardVerificationError(
            "canonical payload must be a JSON object",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        )

    record_type = _resolve_payload_type(resp.kind, parsed)
    try:
        validated_payload = validate(record_type, parsed)
    except SchemaError as exc:
        raise CardVerificationError(
            f"canonical payload failed {record_type} schema validation: {exc}",
            reason_code=ReasonCode.UNTYPED_PROPOSAL,
        ) from exc

    reencoded = dumps(validated_payload)
    if reencoded != raw_bytes:
        raise CardVerificationError(
            "re-canonicalised payload bytes differ from node bytes",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )

    computed_digest = digest_text(record_digest(record_type, validated_payload))
    if computed_digest != resp.canonical_payload_digest:
        raise CardVerificationError(
            "recomputed digest of canonical payload does not match canonical_payload_digest",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )
    if computed_digest != expected_request_digest:
        raise CardVerificationError(
            "recomputed digest of verified payload bytes does not equal approval_request_digest",
            reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        )

    if record_type == "spine.owner_approval":
        _verify_owner_approval_payload(resp, validated_payload)
    else:
        if computed_digest != resp.subject_digest:
            raise CardVerificationError(
                "recomputed digest of canonical payload does not match subject_digest",
                reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            )

    cold_op, sign_purpose, signed_record_type = KIND_SIGNING_SPEC[resp.kind]
    signed_record: dict[str, Any] = validated_payload

    key_fps: list[KeyFingerprintView] = []
    owner_entry = directory.owner_for(resp.account_id)
    node_entry = directory.node_for(resp.node_id)
    if (
        owner_entry is not None
        and owner_entry.cold_root_key_id is not None
        and cold_root_key_id != owner_entry.cold_root_key_id
    ):
        raise CardVerificationError(
            "cold_root_key_id does not match the genesis-pinned cold root for this owner",
            reason_code=ReasonCode.KEY_NOT_IN_KEYSET,
        )
    resolved_cold_kid = cold_root_key_id
    key_fps.append(
        KeyFingerprintView(
            role="Owner cold root",
            full_digest=resolved_cold_kid,
            fingerprint=format_fingerprint(resolved_cold_kid),
        )
    )

    new_keyset: dict[str, Any] | None = None
    new_keys: dict[str, dict[str, Any]] = {}
    known_delegates = active_delegate_key_ids or (node_entry.delegate_key_ids if node_entry else ())

    actions_granted: list[str] = []
    denied_rights: list[str] = sorted(DEFAULT_DENIED_RIGHTS_ACTIONS)
    amounts: list[AmountView] = []
    term_cid: str | None = None
    window_hours: str | None = None
    mandate_id: str | None = None
    delegate_id: str | None = None
    budget_authority_id: str | None = None
    recipient_rules: tuple[str, ...] = ()
    purpose_rules: tuple[str, ...] = ()
    data_scope: tuple[str, ...] = ()
    policy_transition: PolicyTransitionView | None = None
    promotion: PromotionView | None = None
    fault: FaultView | None = None

    if resp.kind == "MANDATE_ISSUE":
        _verify_mandate_card(resp, validated_payload)
        mandate_id = str(validated_payload["mandate_id"])
        delegate_id = str(validated_payload["delegate_id"])
        budget_authority_id = str(validated_payload["budget_authority_id"])
        actions_granted = [str(a) for a in validated_payload["allowed_actions"]]
        allowed_set = set(actions_granted)
        denied_rights = sorted(set(DEFAULT_DENIED_RIGHTS_ACTIONS) - allowed_set)
        recipient_rules = tuple(str(r) for r in validated_payload["recipient_rules"])
        purpose_rules = tuple(str(p) for p in validated_payload["purpose_rules"])
        data_scope = tuple(str(d) for d in validated_payload["data_scope"])
        window_hours = str(validated_payload["budget_window_and_refund_rule"]["window_epochs"])
        amounts.extend(
            _cross_check_limits(
                validated_payload["per_asset_limits"],
                resp.mandate_card.per_asset_limits if resp.mandate_card else None,
                "Budget cap",
            )
        )
        amounts.extend(
            _cross_check_limits(
                validated_payload["fee_limits"],
                resp.mandate_card.fee_limits if resp.mandate_card else None,
                "Fee ceiling",
            )
        )
        for act_lim in validated_payload.get("per_action_limits") or ():
            asset_id = str(act_lim["asset_id"])
            raw_units = str(act_lim["max_amount"])
            exponent = _lookup_exponent(asset_id, {})
            amounts.append(
                AmountView(
                    category=f"Per-action cap ({act_lim['action_kind']})",
                    asset_id=asset_id,
                    exponent=exponent,
                    raw_units=raw_units,
                    exact_decimal=format_exact_amount(raw_units, exponent),
                )
            )
        issuer_kid = validated_payload["attenuation"]["issuer_key_id"]
        if issuer_kid != resolved_cold_kid:
            raise CardVerificationError(
                "mandate attenuation.issuer_key_id does not match the owner's cold_root_key_id",
                reason_code=ReasonCode.KEY_NOT_IN_KEYSET,
            )
        key_fps.append(
            KeyFingerprintView(
                role="Policy digest",
                full_digest=validated_payload["policy_digest"],
                fingerprint=format_fingerprint(validated_payload["policy_digest"]),
            )
        )
        for idx, dkid in enumerate(known_delegates, start=1):
            key_fps.append(
                KeyFingerprintView(
                    role=f"Enrolled delegate key #{idx}",
                    full_digest=dkid,
                    fingerprint=format_fingerprint(dkid),
                )
            )

    elif resp.kind == "EPOCH_BUMP":
        _verify_policy_card(resp, record_type, validated_payload)
        new_keyset, new_kid, new_record = _verify_key_change(resp, validated_payload, current_keyset)
        new_keys = {new_kid: new_record}
        in_force = new_kid in known_delegates
        withdrawn = () if in_force else tuple(known_delegates)
        actions_granted = ["REPLACE_WORKING_KEY"]
        policy_transition = PolicyTransitionView(
            in_force=in_force,
            old_policy_epoch=str(validated_payload["expected_policy_epoch"]),
            new_policy_epoch=str(validated_payload["policy_epoch"]),
            old_delegate_key_ids=withdrawn,
            new_delegate_key_id=new_kid,
            active_policy_root=str(validated_payload["active_policy_root"]),
            keyset_commitment=str(validated_payload["keyset_commitment"]),
            writer_fence=None,
            predecessor_update_digest=validated_payload["predecessor_update_digest"],
        )
        key_fps.append(
            KeyFingerprintView(
                role="New working key",
                full_digest=new_kid,
                fingerprint=format_fingerprint(new_kid),
            )
        )
        key_fps.append(
            KeyFingerprintView(
                role="New keyset commitment",
                full_digest=validated_payload["keyset_commitment"],
                fingerprint=format_fingerprint(validated_payload["keyset_commitment"]),
            )
        )
        key_fps.append(
            KeyFingerprintView(
                role="Active policy root",
                full_digest=validated_payload["active_policy_root"],
                fingerprint=format_fingerprint(validated_payload["active_policy_root"]),
            )
        )
        for idx, dkid in enumerate(withdrawn, start=1):
            key_fps.append(
                KeyFingerprintView(
                    role=f"Superseded delegate key #{idx}",
                    full_digest=dkid,
                    fingerprint=format_fingerprint(dkid),
                )
            )

    elif resp.kind == "CLIENT_REBIND":
        _verify_policy_card(resp, record_type, validated_payload)
        actions_granted = ["CLIENT_REBIND"]
        new_dkid = str(validated_payload["new_delegate_key_id"])
        fence = str(validated_payload["writer_fence"])
        policy_transition = PolicyTransitionView(
            old_policy_epoch=str(validated_payload["expected_policy_epoch"]),
            new_policy_epoch=str(validated_payload["policy_epoch"]),
            old_delegate_key_ids=tuple(known_delegates),
            new_delegate_key_id=new_dkid,
            active_policy_root=None,
            keyset_commitment=None,
            writer_fence=fence,
            predecessor_update_digest=validated_payload["predecessor_update_digest"],
        )
        key_fps.append(
            KeyFingerprintView(
                role="New delegate key",
                full_digest=new_dkid,
                fingerprint=format_fingerprint(new_dkid),
            )
        )
        key_fps.append(
            KeyFingerprintView(
                role="Writer fence",
                full_digest=fence,
                fingerprint=format_fingerprint(fence),
            )
        )
        for idx, dkid in enumerate(known_delegates, start=1):
            key_fps.append(
                KeyFingerprintView(
                    role=f"Previous delegate key #{idx}",
                    full_digest=dkid,
                    fingerprint=format_fingerprint(dkid),
                )
            )

    elif resp.kind == "PROMOTION_APPROVAL":
        pc = resp.promotion_card
        if pc is not None:
            if pc.source_revision_digest != validated_payload["subject_digest"]:
                raise CardVerificationError(
                    "promotion_card.source_revision_digest does not match signed subject_digest",
                    reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                )
            raise CardVerificationError(
                "promotion_card supplies unbound fields (proposal_id, target_object_id, "
                "target_spine_class, expected_head_digest, bom_revision_digest) not bound "
                "by verified spine.owner_approval bytes",
                reason_code=ReasonCode.UNTYPED_PROPOSAL,
            )
        promotion = _promotion_view(resp)
        actions_granted = [
            f"SPINE_PROMOTE_{promotion.target_spine_class}" if promotion else "SPINE_PROMOTE"
        ]
        key_fps.append(
            KeyFingerprintView(
                role="Subject revision digest",
                full_digest=validated_payload["subject_digest"],
                fingerprint=format_fingerprint(validated_payload["subject_digest"]),
            )
        )

    elif resp.kind == "ACTION_APPROVAL":
        if validated_payload["principal_id"] != resp.account_id:
            raise CardVerificationError(
                "action_intent principal_id does not match response account_id",
                reason_code=ReasonCode.PRINCIPAL_MISMATCH,
            )
        if validated_payload["expires_at"] != resp.expires_at:
            raise CardVerificationError(
                "action_intent expires_at does not match response expires_at",
                reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            )
        if validated_payload["endpoint_binding"] != resp.node_id:
            raise CardVerificationError(
                "action_intent endpoint_binding does not match response node_id",
                reason_code=ReasonCode.PRINCIPAL_MISMATCH,
            )
        ac = resp.action_card
        if ac is not None:
            if (
                ac.action_kind.value != validated_payload["action_kind"]
                or ac.recipient_authority_id != validated_payload["recipient_authority_id"]
                or ac.term_cid != validated_payload["term_cid"]
                or ac.expires_at != validated_payload["expires_at"]
            ):
                raise CardVerificationError(
                    "action_card summary does not match canonical action_intent bytes",
                    reason_code=ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                )
        actions_granted = [str(validated_payload["action_kind"])]
        denied_rights = sorted(set(DEFAULT_DENIED_RIGHTS_ACTIONS) - set(actions_granted))
        delegate_id = str(validated_payload["delegate_id"])
        recipient_rules = (str(validated_payload["recipient_authority_id"]),)
        purpose_rules = (str(validated_payload["purpose"]),)
        term_cid = validated_payload["term_cid"]
        fault = _verify_fault(validated_payload, None if ac is None else ac.disposition)
        amounts.extend(
            _cross_check_limits(
                validated_payload["all_in_asset_limits"],
                ac.all_in_asset_limits if ac else None,
                "All-in limit" if fault is None else "Highest cost of this fault (not the expected cost)",
            )
        )
        signed_record = validate(
            "spine.owner_approval",
            {
                "schema": "wwaa-poc/spine.owner_approval/1",
                "kind": "ACTION_APPROVAL",
                "subject_digest": computed_digest,
                "account_id": resp.account_id,
                "node_id": resp.node_id,
                "expires_at": resp.expires_at,
            },
        )

    expires_epoch_int = parse_index(resp.expires_at)
    clock_unavailable = current_epoch is CLOCK_UNAVAILABLE
    if isinstance(current_epoch, int):
        remaining_hours: int | None = max(0, expires_epoch_int - current_epoch)
        is_expired = resp.status == "EXPIRED" or current_epoch >= expires_epoch_int
        current_epoch_str: str | None = str(current_epoch)
    else:
        remaining_hours = None
        is_expired = resp.status == "EXPIRED"
        current_epoch_str = None

    effective_status = resolved_status or resp.status
    if effective_status == "PENDING" and is_expired:
        effective_status = "EXPIRED"

    owner_petname: str | None = None
    non_ascii_warning = False
    if owner_entry and owner_entry.petname:
        owner_petname, warned = sanitize_display_text(owner_entry.petname)
        non_ascii_warning = non_ascii_warning or warned

    node_endpoint: str | None = None
    if node_entry:
        node_endpoint, warned = sanitize_display_text(node_entry.mesh_url)
        non_ascii_warning = non_ascii_warning or warned

    return VerifiedApprovalCard(
        approval_request_digest=resp.approval_request_digest,
        kind=resp.kind,
        kind_title=KIND_TITLES[resp.kind] if fault is None else "Admit a Fault",
        account_id=resp.account_id,
        owner_petname=owner_petname,
        node_id=resp.node_id,
        node_endpoint=node_endpoint,
        status=effective_status,
        subject_digest=resp.subject_digest,
        canonical_payload_digest=computed_digest,
        canonical_payload_type=record_type,
        canonical_payload=validated_payload,
        canonical_json=reencoded.decode("utf-8"),
        signed_record_type=signed_record_type,
        signed_record=signed_record,
        cold_op=cold_op,
        sign_purpose=sign_purpose,
        key_fingerprints=tuple(key_fps),
        actions_granted=tuple(actions_granted),
        denied_rights_actions=tuple(denied_rights),
        amounts=tuple(amounts),
        term_cid=term_cid,
        expires_at_epoch=resp.expires_at,
        current_epoch=current_epoch_str,
        remaining_hours=remaining_hours,
        window_hours=window_hours,
        is_expired=is_expired,
        clock_unavailable=clock_unavailable,
        mandate_id=mandate_id,
        delegate_id=delegate_id,
        budget_authority_id=budget_authority_id,
        recipient_rules=recipient_rules,
        purpose_rules=purpose_rules,
        data_scope=data_scope,
        policy_transition=policy_transition,
        promotion=promotion,
        fault=fault,
        new_keyset=new_keyset,
        new_keys=new_keys,
        non_ascii_warning=non_ascii_warning,
    )


__all__ = [
    "ASSET_EXPONENTS",
    "CLOCK_UNAVAILABLE",
    "KIND_SIGNING_SPEC",
    "KIND_TITLES",
    "AmountView",
    "CardVerificationError",
    "FaultView",
    "KeyFingerprintView",
    "PolicyTransitionView",
    "PromotionView",
    "VerifiedApprovalCard",
    "format_exact_amount",
    "format_fingerprint",
    "sanitize_display_text",
    "verify_and_build_card",
]

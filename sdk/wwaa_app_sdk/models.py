"""Generated Pydantic v2 models for the Local Agent API v1.

DO NOT EDIT BY HAND. Regenerate with ``python3 tools/gen_sdk.py``.
Source: ``sdk/wwaa_app_sdk/openapi/local_agent_api.v1.openapi.json``.
This module imports only the standard library and pydantic (never protocol code).
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

CAPABILITIES: tuple[str, ...] = ('read', 'draft', 'ingest', 'sealed.open')
# The edition of the WWAA specification that this API follows in part. Not a conformance claim.
SPECIFICATION_EDITION = 'v5.6.2'


class _StrictSdkModel(BaseModel):
    """Base for request models; refuses members the node does not define."""

    model_config = ConfigDict(extra="forbid")


class _ResponseSdkModel(BaseModel):
    """Base for response models; ignores members that a newer node may add.

    A member that must be understood is named in ``critical_extensions``. This
    SDK implements none, so it refuses a response that names one.
    """

    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def _refuse_critical_extensions(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("critical_extensions"):
            raise ValueError("unsupported critical extensions: %s" % (data["critical_extensions"],))
        return data


# Event kinds of this API version. ``AgentEvent.kind`` may also hold a newer one.
EventKind = Literal['request.quote', 'request.sealed_delivery', 'request.observation', 'request.evaluation', 'notice.acceptance', 'notice.dispute', 'operation.updated', 'approval.resolved', 'hold.updated', 'receipt.final', 'sealed.received', 'episode.captured', 'spine.status_changed', 'policy.epoch_changed', 'writer.fenced', 'bundle.updated']


class ActionKind(str, Enum):
    'Closed action vocabulary. See the module docstring for why each name exists.'

    DISCOVER = 'DISCOVER'
    QUOTE_ACCEPT = 'QUOTE_ACCEPT'
    PAY_HOLD = 'PAY_HOLD'
    CONSULT_EXECUTE = 'CONSULT_EXECUTE'
    DISPUTE_SUBMIT = 'DISPUTE_SUBMIT'
    AI_TRAINING = 'AI_TRAINING'
    REDISTRIBUTE = 'REDISTRIBUTE'
    OBSERVE = 'OBSERVE'
    TRANSFER = 'TRANSFER'
    QUOTE_OFFER = 'QUOTE_OFFER'
    DELIVER_SEALED = 'DELIVER_SEALED'
    HOLD_RELEASE = 'HOLD_RELEASE'
    ATTEST = 'ATTEST'
    PUBLISH = 'PUBLISH'
    EXPORT_STATE = 'EXPORT_STATE'
    DELEGATE = 'DELEGATE'


class Decision(str, Enum):
    'Three-way result. Anything but ALLOW stops the operation (RGT-012, v5.6.2 folio 125).'

    ALLOW = 'ALLOW'
    DENY = 'DENY'
    INDETERMINATE = 'INDETERMINATE'


class ReasonCode(str, Enum):
    'Gate, border and ledger reason codes.'

    UNTYPED_PROPOSAL = 'UNTYPED_PROPOSAL'
    ACTION_NOT_IN_MANDATE = 'ACTION_NOT_IN_MANDATE'
    RECIPIENT_NOT_ALLOWED = 'RECIPIENT_NOT_ALLOWED'
    DATA_SCOPE_EXCEEDED = 'DATA_SCOPE_EXCEEDED'
    BUDGET_EXCEEDED = 'BUDGET_EXCEEDED'
    FEE_LIMIT_EXCEEDED = 'FEE_LIMIT_EXCEEDED'
    MANDATE_EXPIRED = 'MANDATE_EXPIRED'
    POLICY_EPOCH_SUPERSEDED = 'POLICY_EPOCH_SUPERSEDED'
    KEY_NOT_IN_KEYSET = 'KEY_NOT_IN_KEYSET'
    TERMS_NOT_PINNED = 'TERMS_NOT_PINNED'
    TERM_CID_MISMATCH = 'TERM_CID_MISMATCH'
    UNKNOWN_CRITICAL_EXTENSION = 'UNKNOWN_CRITICAL_EXTENSION'
    GRANT_RESTRICTED = 'GRANT_RESTRICTED'
    DELEGATION_WIDENING = 'DELEGATION_WIDENING'
    WRITER_FENCED = 'WRITER_FENCED'
    APPROVAL_REQUIRED = 'APPROVAL_REQUIRED'
    RESERVATION_PENDING = 'RESERVATION_PENDING'
    EFFECT_UNKNOWN = 'EFFECT_UNKNOWN'
    STATUS_WATERMARK_STALE = 'STATUS_WATERMARK_STALE'
    VERIFICATION_UNAVAILABLE = 'VERIFICATION_UNAVAILABLE'
    PROCEDURE_NOT_CURRENT = 'PROCEDURE_NOT_CURRENT'
    MANDATE_ISSUER_NOT_COLD_ROOT = 'MANDATE_ISSUER_NOT_COLD_ROOT'
    PRINCIPAL_MISMATCH = 'PRINCIPAL_MISMATCH'
    POLICY_UPDATE_NOT_COLD_ROOT = 'POLICY_UPDATE_NOT_COLD_ROOT'
    POLICY_EPOCH_CAS_CONFLICT = 'POLICY_EPOCH_CAS_CONFLICT'
    ROYALTY_NO_UTILIZATION_EVENT = 'ROYALTY_NO_UTILIZATION_EVENT'
    EVIDENCE_SIGNATURE_INVALID = 'EVIDENCE_SIGNATURE_INVALID'
    NOT_MECHANICAL = 'NOT_MECHANICAL'
    COORDINATE_ALREADY_SIGNED = 'COORDINATE_ALREADY_SIGNED'
    EVIDENCE_EQUIVOCATED = 'EVIDENCE_EQUIVOCATED'
    PAYLOAD_DIGEST_MISMATCH = 'PAYLOAD_DIGEST_MISMATCH'
    NOT_YET_VALID = 'NOT_YET_VALID'
    VALIDITY_EXPIRED = 'VALIDITY_EXPIRED'
    NONCE_REPLAY = 'NONCE_REPLAY'
    COSIGN_MISSING = 'COSIGN_MISSING'
    COSIGN_SAME_KEY = 'COSIGN_SAME_KEY'
    SLOT_MISMATCH = 'SLOT_MISMATCH'
    EQUIVOCATION_PROVEN = 'EQUIVOCATION_PROVEN'
    EXTENSION_MISSING = 'EXTENSION_MISSING'
    OPERATION_ID_MISMATCH = 'OPERATION_ID_MISMATCH'
    APPROVAL_CONSUMED = 'APPROVAL_CONSUMED'

    @classmethod
    def _missing_(cls, value: object) -> ReasonCode | None:
        """Keep the text of a code that a newer node added."""
        if not isinstance(value, str):
            return None
        member = str.__new__(cls, value)
        member._name_ = value
        member._value_ = value
        return member


class Stage(str, Enum):
    'Operation lifecycle stage. One spelling each (plan frozen names, C1 §9).'

    DRAFT = 'DRAFT'
    ELIGIBLE = 'ELIGIBLE'
    RESERVED = 'RESERVED'
    DISPATCHED = 'DISPATCHED'
    UNKNOWN = 'UNKNOWN'
    CONFIRMED = 'CONFIRMED'
    SETTLED = 'SETTLED'
    DENIED = 'DENIED'
    EXPIRED = 'EXPIRED'


class SubState(str, Enum):
    'Sub-state of INDETERMINATE only.'

    NEEDS_APPROVAL = 'NEEDS_APPROVAL'
    PENDING = 'PENDING'
    STALE = 'STALE'


class ActionLimitView(_StrictSdkModel):
    'Per-action spending cap matching amended ``auth.mandate.per_action_limits``.'

    action_kind: ActionKind
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    max_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class AllocationLeg(_ResponseSdkModel):
    'One finalised payout leg per beneficiary as an integer micro-unit string.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    basis_points: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,3}|10000)$')
    payee_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    role_label: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class AppSchemaRegisterRequest(_StrictSdkModel):
    'Register an application JSON Schema document; node computes app_schema_cid.'

    schema_document: dict[str, Any]


class AppSchemaRegisterResponse(_ResponseSdkModel):
    'Canonical digest of a registered application schema.'

    app_schema_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')


class AppTermsObject(_StrictSdkModel):
    'Opaque application terms container; protocol hashes and never interprets body.'

    app_schema_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')
    body: dict[str, Any]


class AppTermsObjectRead(AppTermsObject, _ResponseSdkModel):
    '``AppTermsObject`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class ApprovalHandoff(_ResponseSdkModel):
    'Hand-off link to the owner console for owner-only actions (CLI-011, v5.6.2 folio 383).'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    approval_request_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    expires_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    kind: Literal['MANDATE_ISSUE', 'PROMOTION_APPROVAL', 'CLIENT_REBIND', 'EPOCH_BUMP', 'ACTION_APPROVAL']
    node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    status: Literal['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED'] = 'PENDING'
    url: str = Field(min_length=1, max_length=512)


class AssetLimitView(_StrictSdkModel):
    'Per-asset spending or fee cap in a mandate.'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    max_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class BalanceEntry(_ResponseSdkModel):
    'One balance row as reported by the node (rule 15, ruling 17).'

    account_ref: str = Field(pattern='^(?:(?:spendable|hold|lien|bond_free|bond_frozen):[a-z0-9][a-z0-9._:-]{0,127}|commons:collector|commons:reserve|issuer|suspense)$')
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    booked: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    booked_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    exponent: int = Field(ge=0.0, le=18.0)
    kind: Literal['spendable', 'hold', 'lien', 'bond_free', 'bond_frozen', 'commons', 'issuer', 'suspense']
    live: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    live_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    ref_epoch: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class BomArtifact(_StrictSdkModel):
    'Artifact described by a SPINE-BOM manifest.'

    digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    kind: Literal['ANSWER', 'PROCEDURE']
    object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    revision_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class BomArtifactRead(BomArtifact, _ResponseSdkModel):
    '``BomArtifact`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BomLimits(_StrictSdkModel):
    'Closure bounds declared on a SPINE-BOM manifest.'

    cycle_rule: Literal['REJECT'] = 'REJECT'
    max_depth: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    max_edges: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    max_nodes: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class BomLimitsRead(BomLimits, _ResponseSdkModel):
    '``BomLimits`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BomRevisionRef(_StrictSdkModel):
    'Reference to one upstream revision in a SPINE-BOM dependency list.'

    digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    issuer: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    revision_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class BomRevisionRefRead(BomRevisionRef, _ResponseSdkModel):
    '``BomRevisionRef`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BomRights(_StrictSdkModel):
    'Rights metadata attached to one BOM dependency edge.'

    actions: list[ActionKind] = Field(default_factory=list)
    grant_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    license_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class BomRightsRead(BomRights, _ResponseSdkModel):
    '``BomRights`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BomRoyalty(_StrictSdkModel):
    'Royalty policy reference attached to one BOM dependency edge.'

    obligation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    royalty_policy_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class BomRoyaltyRead(BomRoyalty, _ResponseSdkModel):
    '``BomRoyalty`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BomUnknownDependency(_StrictSdkModel):
    'Unresolved dependency entry recorded in a SPINE-BOM manifest.'

    hint_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    reason: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class BomUnknownDependencyRead(BomUnknownDependency, _ResponseSdkModel):
    '``BomUnknownDependency`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)


class BudgetBreakdown(_ResponseSdkModel):
    'Node-computed mandate budget breakdown; UNKNOWN exposure remains counted (CLI-007, v5.6.2 folio 382, ruling 17).'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    budget_authority_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    exponent: int = Field(ge=0.0, le=18.0)
    held_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    held_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    limit_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    limit_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    remaining_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    remaining_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    spent_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    spent_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    unknown_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    unknown_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')


class BundleExportRequest(_StrictSdkModel):
    'Request active-state bundle export; always requires owner approval (CLI-017, v5.6.2 folio 385).'

    target_delegate_key_id: str = Field(pattern='^s512:[0-9a-f]{128}$')
    target_node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class BundleImportReport(_ResponseSdkModel):
    'Verification report comparing the node and independent verifier outputs.'

    items_verified: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    manifest_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    verify2_equal: bool
    writer_fence: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class BundleImportRequest(_StrictSdkModel):
    'Request active-state bundle import from opaque base64 bundle bytes.'

    bundle_b64: str = Field(min_length=1)
    expected_manifest_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class DisputeNoticeProjection(_ResponseSdkModel):
    'Structured dispute projection carried on ``notice.dispute`` events.'

    alleged_rule: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    case_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    deadline_epoch: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    disposition_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    disputed_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    disputed_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    exponent: int = Field(ge=0.0, le=18.0)
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payee_receives_limit: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    payee_receives_limit_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    payer_receives_limit: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    payer_receives_limit_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    proposed_payee_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    proposed_payee_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    proposed_payer_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    proposed_payer_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    state: Literal['OPEN', 'PROVISIONAL_HOLD', 'REVIEW_READY', 'DECIDED', 'DISPOSED', 'CLOSED']

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"payee_receives_limit": ["payee_receives_limit_display"], "payer_receives_limit": ["payer_receives_limit_display"], "proposed_payee_amount": ["proposed_payee_amount_display"], "proposed_payer_amount": ["proposed_payer_amount_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class EarningsPayeeTotal(_ResponseSdkModel):
    'Cumulative settled-allocation credit for one payee and role.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    payee_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    role_label: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class EpisodeIngestRequest(_StrictSdkModel):
    'Ingest external material as a captured, unpromoted Episode (v5.6.2 folio 116).'

    app_schema_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')
    object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: dict[str, Any]
    purpose: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    valid_from: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    valid_to: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')


class EpisodeIngestResponse(_ResponseSdkModel):
    'Captured Episode confirmation with node-assigned source label.'

    object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    source_label: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    spine_class: Literal['EPISODES'] = 'EPISODES'
    status: Literal['CAPTURED'] = 'CAPTURED'


class EventVerification(_ResponseSdkModel):
    'Border verification metadata attached to each feed event.'

    checkpoint_seq: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    policy_epoch: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    sender_authority_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    verified: bool


class FrozenSliceView(_ResponseSdkModel):
    'One provisionally frozen slice on an open hold.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    slice_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class HealthResponse(_ResponseSdkModel):
    'Node liveness and current watermark summary.'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    policy_epoch: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    status: Literal['ok', 'degraded']
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class HoldOpenClaimView(_ResponseSdkModel):
    'What one party is still owed after a coverage breach.'

    account_ref: str
    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    secured_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    secured_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')


class HoldUpdatedPayload(_ResponseSdkModel):
    'Payload of hold.updated. Each present amount requires its display twin.'

    bond_lien_released: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    bond_lien_released_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    breach_open: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    breach_open_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    breach_secured: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    breach_secured_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    demurrage: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    demurrage_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    hold_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    hold_ids: list[str] | None = None
    locked_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    locked_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    payee_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    payee_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    principal_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    principal_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    rebate: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    rebate_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    returned: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    returned_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    state: Literal['OPEN', 'FROZEN', 'SETTLED', 'RELEASED', 'COVERAGE_BREACH']
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"bond_lien_released": ["bond_lien_released_display"], "breach_open": ["breach_open_display"], "breach_secured": ["breach_secured_display"], "demurrage": ["demurrage_display"], "locked_amount": ["locked_amount_display"], "payee_amount": ["payee_amount_display"], "principal_amount": ["principal_amount_display"], "rebate": ["rebate_display"], "returned": ["returned_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class MandateActionLimitView(_ResponseSdkModel):
    'Response view of a mandate per-action spending cap with node-formatted display string.'

    action_kind: ActionKind
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    max_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    max_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')


class MandateAssetLimitView(_ResponseSdkModel):
    'Response view of a mandate per-asset spending or fee cap with node-formatted display string.'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    max_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    max_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')


class MetaResponse(_ResponseSdkModel):
    'API version, snapshot digest, closed action kinds and caller capabilities.'

    action_kinds: list[ActionKind]
    api_version: Literal['v1'] = 'v1'
    capabilities: list[Literal['read', 'draft', 'ingest', 'sealed.open']]
    openapi_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class MoneyAmount(_ResponseSdkModel):
    'Typed value with base-10 integer amount string and node display string (v5.6.2 folio 516, rule 15, ruling 17).'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    exponent: int = Field(ge=0.0, le=18.0)


class NoticeAcceptancePayload(_ResponseSdkModel):
    'Payload of notice.acceptance. max_total requires max_total_display.'

    max_total: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    max_total_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    quote_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    stage: str | None = None
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"max_total": ["max_total_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class PeerEntry(_ResponseSdkModel):
    'One genesis owner account and the node that serves it.'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class PromotionProposalRequest(_StrictSdkModel):
    'Request a SPINE promotion; commit is never exposed to apps (v5.6.2 folios 102 and 522).'

    bom_revision_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    expected_head_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    source_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    target_object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    target_spine_class: Literal['STATE', 'PROCEDURES', 'INVARIANTS', 'NOTES']


class ReceiptFinalPayload(_ResponseSdkModel):
    'Payload of receipt.final. Each present amount requires its display twin.'

    bom_revision_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    checkpoint_seq: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    finality_basis: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payee_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    payee_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    payer_net_cost: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    payer_net_cost_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    receipt_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"payee_amount": ["payee_amount_display"], "payer_net_cost": ["payer_net_cost_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class ReceiptSummary(_ResponseSdkModel):
    'Finalised ledger receipt summary attached to an operation (v5.6.2 folio 516).'

    accepted_contract_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    allocation_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    checkpoint_seq: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    finality_basis: str = Field(pattern='^s512:[0-9a-f]{128}$')
    receipt_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    status: Literal['ACCEPTED', 'REJECTED', 'UNKNOWN']


class ReconcileRequest(_StrictSdkModel):
    'Optional note when asking for the recorded outcome of an UNKNOWN operation.'

    note: str | None = Field(default=None, max_length=256)


class RedeliverRequest(_StrictSdkModel):
    'Explicit request to send the stored signed bytes of an UNKNOWN operation again.'

    confirm_execute: Literal[True]
    intent_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class RoyaltySplitWeight(_ResponseSdkModel):
    'One beneficiary split weight in basis points as an integer string.'

    basis_points: str = Field(pattern='^(0|[1-9][0-9]{0,3}|10000)$')
    payee_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    per_use_amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    per_use_amount_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    role_label: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"per_use_amount": ["per_use_amount_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class SealedCreateRequest(_StrictSdkModel):
    'Request sealing opaque plaintext to a recipient; crypto runs inside node/signer.'

    in_reply_to: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    plaintext: dict[str, Any]
    recipient_authority_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    resource_ref: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    term_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')
    valid_expires_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    valid_not_before: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class SealedOpenRequest(_StrictSdkModel):
    'Request to open a sealed delivery addressed to this owner.'

    purpose: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class SealedOpenResponse(_ResponseSdkModel):
    'Decrypted opaque payload for the owner; served with Cache-Control: no-store.'

    episode_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    plaintext: dict[str, Any]
    sealed_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    sender_authority_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    term_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')


class SpineRevisionView(_ResponseSdkModel):
    'Read view of one immutable SPINE revision and its derived status (v5.6.2 folios 100 and 101).'

    author_principal: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    compartment: Literal['PRIVATE', 'MESH', 'PUBLIC_ADVISORY']
    license_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    observed_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    payload: dict[str, Any] = Field(default_factory=dict)
    payload_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    purpose: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    recorded_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    source_label: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    spine_class: Literal['STATE', 'PROCEDURES', 'INVARIANTS', 'NOTES', 'EPISODES']
    status: Literal['CAPTURED', 'EVALUATED', 'PROMOTED', 'REJECTED', 'WITHDRAWN', 'STALE', 'GENESIS_SEEDED']
    supersedes: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    valid_from: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    valid_to: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')


class TermsFeeLine(_StrictSdkModel):
    'One typed fee line in protocol terms.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    fee_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payee_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class TermsFeeLineView(_ResponseSdkModel):
    'Response view of one protocol-terms fee line with node-formatted display string.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    fee_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payee_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class TermsHoldLine(_StrictSdkModel):
    'One typed hold line in protocol terms (flat list per frozen contract).'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    claim_window_epochs: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    default_action: Literal['release', 'settle'] | None = None
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    max_hold_epochs: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    release_rule_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    settle_slot: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class TermsHoldLineView(_ResponseSdkModel):
    'Response view of one protocol-terms hold line with node-formatted display string.'

    amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    claim_window_epochs: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    default_action: Literal['release', 'settle'] | None = None
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    max_hold_epochs: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    release_rule_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    settle_slot: str | None = Field(default=None, pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')


class TermsHoldPreview(_ResponseSdkModel):
    'Node-computed hold lock preview including carry buffer (rule 15, ruling 17).'

    carry_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    carry_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    locked_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    locked_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    max_hold_epochs: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    principal_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    principal_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')


class TermsRightsDependency(_StrictSdkModel):
    'One rights/royalty dependency pinned inside protocol terms.'

    bom_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    fee: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    license_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    payer_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    royalty_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class TermsRightsDependencyView(_ResponseSdkModel):
    'Response view of one rights/royalty dependency with node-formatted display string.'

    bom_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    fee: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    fee_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    license_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    payer_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    royalty_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class TransferTarget(_ResponseSdkModel):
    'Standby runtime and delegate identity provisioned in genesis.'

    delegate_key_id: str = Field(pattern='^s512:[0-9a-f]{128}$')
    node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')


class AllocationResponse(_ResponseSdkModel):
    'Finalised ledger allocation legs bound to a royalty policy and BOM revision.'

    allocation_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    bom_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    checkpoint_seq: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    exponent: int = Field(ge=0.0, le=18.0)
    finalized: Literal[True] = True
    gross_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    gross_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    legs: list[AllocationLeg] = Field(min_length=1)
    royalty_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    use_receipt_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    utilization_event_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class BalancesResponse(_ResponseSdkModel):
    "Account balances at the node's current watermark."

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    balances: list[BalanceEntry]
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class BomDependency(_StrictSdkModel):
    'One declared dependency edge in a SPINE-BOM manifest.'

    edge_type: Literal['DERIVED_FROM', 'SUPPORTS', 'CONTRADICTS', 'SUPERSEDES', 'INVALIDATES']
    materiality: Literal['ESSENTIAL', 'CORROBORATING', 'BACKGROUND', 'EXECUTION_ONLY']
    ordinal: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    ref: BomRevisionRef
    rights: BomRights
    royalty: BomRoyalty


class BomDependencyRead(BomDependency, _ResponseSdkModel):
    '``BomDependency`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)
    ref: BomRevisionRefRead
    rights: BomRightsRead
    royalty: BomRoyaltyRead


class BomRevokedDependency(_StrictSdkModel):
    'Revoked dependency entry recorded in a SPINE-BOM manifest.'

    ref: BomRevisionRef
    withdrawal_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class BomRevokedDependencyRead(BomRevokedDependency, _ResponseSdkModel):
    '``BomRevokedDependency`` as received. Members that a newer node adds are ignored.'

    model_config = ConfigDict(extra='ignore', from_attributes=True)
    ref: BomRevisionRefRead


class DraftProposedParams(_StrictSdkModel):
    'Parameters attached to an unsigned DraftIntent.'

    amount: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    app_terms: AppTermsObject | None = None
    disposition_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    evidence_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    fault_authority_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    hold_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    in_reply_to: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    registration: Literal['rights.grant', 'rights.license', 'royalty_policy', 'completion.attestation', 'rights.utilization_event', 'rights.use_receipt'] | None = None
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verdict: Literal['SATISFIED', 'NOT_SATISFIED', 'INDETERMINATE'] | None = None


class EarningsResponse(_ResponseSdkModel):
    'Cumulative per-payee credits across settled allocations at this watermark.'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    allocation_digests: list[str] = Field(default_factory=list)
    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    commons_demurrage: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    commons_demurrage_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    exponent: int = Field(ge=0.0, le=18.0)
    payees: list[EarningsPayeeTotal] = Field(default_factory=list)
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"commons_demurrage": ["commons_demurrage_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class HoldEntry(_ResponseSdkModel):
    "One hold row as seen by the owner's node (rule 15, ruling 17)."

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    carry_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    carry_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    exponent: int = Field(ge=0.0, le=18.0)
    frozen_slices: list[FrozenSliceView] = Field(default_factory=list)
    hold_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    live_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    live_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    locked_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    locked_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    max_hold_epochs: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    open_claims: list[HoldOpenClaimView] = Field(default_factory=list)
    principal_amount: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    principal_amount_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    state: Literal['OPEN', 'FROZEN', 'SETTLED', 'RELEASED', 'COVERAGE_BREACH']
    term_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')


class HoldUpdatedEvent(_ResponseSdkModel):
    'Agent event whose kind is hold.updated.'

    deadline: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    dispute: DisputeNoticeProjection | None = None
    episode_id: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    event_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    kind: Literal['hold.updated']
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: HoldUpdatedPayload | None = None
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    seq: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verification: EventVerification


class MandateRequestInput(_StrictSdkModel):
    'Unsigned request asking the owner to issue a mandate on the owner console.'

    allowed_actions: list[ActionKind] = Field(min_length=1)
    budget_authority_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    data_scope: list[str]
    expires_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    fee_limits: list[AssetLimitView] = Field(default_factory=list)
    per_action_limits: list[ActionLimitView] = Field(default_factory=list)
    per_asset_limits: list[AssetLimitView]
    purpose_rules: list[str]
    recipient_rules: list[str]
    window_epochs: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class MandateSummary(_ResponseSdkModel):
    "Read view of an active mandate as seen by the owner's node."

    allowed_actions: list[ActionKind]
    budget_authority_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    data_scope: list[str]
    delegate_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    depth_remaining: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    expires_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    fee_limits: list[MandateAssetLimitView]
    mandate_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    mandate_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    parent_mandate_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    per_action_limits: list[MandateActionLimitView] = Field(default_factory=list)
    per_asset_limits: list[MandateAssetLimitView]
    policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    principal_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    purpose_rules: list[str]
    recipient_rules: list[str]


class NoticeAcceptanceEvent(_ResponseSdkModel):
    'Agent event whose kind is notice.acceptance.'

    deadline: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    dispute: DisputeNoticeProjection | None = None
    episode_id: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    event_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    kind: Literal['notice.acceptance']
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: NoticeAcceptancePayload | None = None
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    seq: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verification: EventVerification


class PeersResponse(_ResponseSdkModel):
    'Owner accounts other than the caller that have a node. Identifiers only.'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    peers: list[PeerEntry]


class PinnedProtocolTermsView(_ResponseSdkModel):
    'Response view of pinned protocol terms carrying node-formatted display strings (ruling 17).'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    bond_ref: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    completion_predicate_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    dispute_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    exponent: int = Field(ge=0.0, le=18.0)
    fees: list[TermsFeeLineView] = Field(default_factory=list)
    holds: list[TermsHoldLineView] = Field(default_factory=list)
    observation_slots: list[str] = Field(default_factory=list)
    price: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    price_display: str = Field(pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    rights_dependencies: list[TermsRightsDependencyView] = Field(default_factory=list)


class ProtocolTermsInput(_StrictSdkModel):
    'Closed economic terms evaluated by the gate and ledger (CLI-013, v5.6.2 folio 384).'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    bond_ref: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    completion_predicate_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    dispute_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    exponent: int = Field(ge=0.0, le=18.0)
    fees: list[TermsFeeLine] = Field(default_factory=list)
    holds: list[TermsHoldLine] = Field(default_factory=list)
    observation_slots: list[str] = Field(default_factory=list)
    price: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    rights_dependencies: list[TermsRightsDependency] = Field(default_factory=list)


class ReceiptFinalEvent(_ResponseSdkModel):
    'Agent event whose kind is receipt.final.'

    deadline: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    dispute: DisputeNoticeProjection | None = None
    episode_id: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    event_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    kind: Literal['receipt.final']
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: ReceiptFinalPayload | None = None
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    seq: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verification: EventVerification


class RoyaltyPolicyResponse(_ResponseSdkModel):
    'Genesis schedule or registered royalty policy pinned to a BOM revision.'

    asset_id: str = Field(pattern='^[a-z0-9][a-z0-9:_-]{0,63}$')
    bom_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    cascade: Literal['NONE'] = 'NONE'
    exponent: int = Field(ge=0.0, le=18.0)
    fee_split: list[RoyaltySplitWeight] = Field(min_length=1)
    license_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    pool_account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    pool_split: list[RoyaltySplitWeight] = Field(min_length=1)
    royalty_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')


class SpineQueryResponse(_ResponseSdkModel):
    "Matching SPINE revisions at the node's watermark."

    revisions: list[SpineRevisionView]
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class UntypedAgentEvent(_ResponseSdkModel):
    'Agent event whose payload carries no protocol amount.'

    deadline: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    dispute: DisputeNoticeProjection | None = None
    episode_id: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    event_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    kind: Literal['request.quote', 'request.sealed_delivery', 'request.observation', 'request.evaluation', 'notice.dispute', 'operation.updated', 'approval.resolved', 'sealed.received', 'episode.captured', 'spine.status_changed', 'policy.epoch_changed', 'writer.fenced', 'bundle.updated']
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: dict[str, Any] = Field(default_factory=dict)
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    seq: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verification: EventVerification


_AMOUNT_EVENT_PAYLOADS: dict[str, type[BaseModel]] = {
    'notice.acceptance': NoticeAcceptancePayload,
    'hold.updated': HoldUpdatedPayload,
    'receipt.final': ReceiptFinalPayload,
}

class AgentEvent(_ResponseSdkModel):
    'One durable-cursor event delivered by long-polling GET /agent/v1/events.'

    deadline: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    dispute: DisputeNoticeProjection | None = None
    episode_id: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    event_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    kind: str
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    payload: dict[str, Any] = Field(default_factory=dict)
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    seq: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    verification: EventVerification

    @model_validator(mode='before')
    @classmethod
    def _validate_amount_payload(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        kind = data.get('kind')
        if hasattr(kind, 'value'):
            kind = kind.value
        payload_model = _AMOUNT_EVENT_PAYLOADS.get(kind)
        if payload_model is None:
            return data
        payload = data.get('payload') or {}
        if not isinstance(payload, dict):
            raise ValueError('payload must be an object')
        checked = payload_model.model_validate(payload)
        rewritten = dict(data)
        rewritten['payload'] = checked.model_dump(mode='json', exclude_unset=True)
        return rewritten


class BomDraftRequest(_StrictSdkModel):
    'Unsigned SPINE-BOM draft submitted by an app for node sealing/digesting.'

    artifact: BomArtifact
    bom_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    bom_revision: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    completeness_label: Literal['COMPLETE_FOR_DECLARED_CLOSURE', 'TRUNCATED', 'MISSING_WITNESS', 'UNKNOWN_SOURCE']
    dependencies: list[BomDependency] = Field(default_factory=list)
    limits: BomLimits
    observer_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    revoked_dependencies: list[BomRevokedDependency] = Field(default_factory=list)
    supersedes_manifest_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    unknown_dependencies: list[BomUnknownDependency] = Field(default_factory=list)


class BomResponse(_ResponseSdkModel):
    'Immutable SPINE-BOM read model (v5.6.2 folios 239 and 431).'

    artifact: BomArtifactRead
    bom_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    bom_revision: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    bom_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    completeness_label: Literal['COMPLETE_FOR_DECLARED_CLOSURE', 'TRUNCATED', 'MISSING_WITNESS', 'UNKNOWN_SOURCE']
    dependencies: list[BomDependencyRead]
    evidence_as_of_position: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    evidence_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    evidence_graph_root: str = Field(pattern='^s512:[0-9a-f]{128}$')
    limits: BomLimitsRead
    observer_policy_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    revoked_dependencies: list[BomRevokedDependencyRead]
    royalty_policy_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    supersedes_manifest_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    tenant: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    unknown_dependencies: list[BomUnknownDependencyRead]
    use_receipt_digests: list[str] = Field(default_factory=list)


class DraftIntentRequest(_StrictSdkModel):
    'Unsigned DraftIntent submitted by an app (v5.6.2 folio 610; node overwrites source digest).'

    action_kind: ActionKind
    data_scope: list[str]
    expires_at: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    proposal_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    proposed_params: DraftProposedParams
    purpose: str = Field(pattern='^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$')
    recipient_authority_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    source_manifest_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class HoldsResponse(_ResponseSdkModel):
    "Holds visible to the owner's node at the current watermark."

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    holds: list[HoldEntry]
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class PinnedTermsResponse(_ResponseSdkModel):
    'Canonical pinned terms returned by the node with its term_cid and totals.'

    all_in_total: MoneyAmount
    app_terms: AppTermsObjectRead
    carry_buffer_total: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    carry_buffer_total_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    hash_suite: Literal['shake256-512'] = 'shake256-512'
    hold_previews: list[TermsHoldPreview] = Field(default_factory=list)
    protocol_terms: PinnedProtocolTermsView
    refundable_hold_principal: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    refundable_hold_principal_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    seller_lien: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})$')
    seller_lien_display: str | None = Field(default=None, pattern='^(0|[1-9][0-9]{0,19})\\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$')
    signed: bool = True
    term_cid: str = Field(pattern='^s512:[0-9a-f]{128}$')

    @model_validator(mode='before')
    @classmethod
    def _require_dependent_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            missing: list[str] = []
            rules: dict[str, list[str]] = {"carry_buffer_total": ["carry_buffer_total_display"], "refundable_hold_principal": ["refundable_hold_principal_display"], "seller_lien": ["seller_lien_display"]}
            for key, deps in rules.items():
                if key in data and data[key] is not None:
                    for dep in deps:
                        if data.get(dep) is None:
                            missing.append(dep)
            if missing:
                raise ValueError('missing dependent fields: ' + ', '.join(missing))
        return data


class PrincipalResponse(_ResponseSdkModel):
    'Account policy epoch, watermark, active mandates and budget breakdowns.'

    account_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    budgets: list[BudgetBreakdown]
    mandates: list[MandateSummary]
    node_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    policy_epoch: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')
    transfer_targets: list[TransferTarget] = Field(default_factory=list)
    watermark: str = Field(pattern='^(0|[1-9][0-9]{0,19})$')


class TermsDraftRequest(_StrictSdkModel):
    'Unsigned terms draft submitted by an app; the node canonicalises and hashes.'

    app_terms: AppTermsObject
    protocol_terms: ProtocolTermsInput


class EventFeedResponse(_ResponseSdkModel):
    'Page of ordered events plus durable cursor for the next long-poll.'

    events: list[AgentEvent]
    has_more: bool
    next_cursor: str


class BundleImportsListResponse(_ResponseSdkModel):
    'Import bundle reports held by this node, ordered newest first.'

    imports: list[BundleResponse]


class BundleResponse(_ResponseSdkModel):
    'Status and opaque payload/report of an active-state bundle operation.'

    approval: ApprovalHandoff | None = None
    bundle_b64: str | None = None
    bundle_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    direction: Literal['EXPORT', 'IMPORT']
    import_report: BundleImportReport | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    status: Literal['NEEDS_APPROVAL', 'PENDING', 'READY', 'IMPORTED', 'REJECTED']


class DraftDecisionResponse(_ResponseSdkModel):
    'Evaluated gate outcome for a submitted DraftIntent (RGT-012, v5.6.2 folios 125 and 610).'

    action_intent_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    approval: ApprovalHandoff | None = None
    bom_revision_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    decision: Decision
    next_poll_ms: int | None = Field(default=None, ge=0.0, le=60000.0)
    operation_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    original_operation_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    proposal_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    reason_codes: list[ReasonCode]
    signer_invoked: bool
    stage: Stage
    sub_state: SubState | None = None
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class MandateRequestResponse(_ResponseSdkModel):
    'Always returns INDETERMINATE/NEEDS_APPROVAL with an owner-console hand-off link.'

    approval: ApprovalHandoff
    decision: Literal['INDETERMINATE'] = 'INDETERMINATE'
    reason_codes: list[ReasonCode]
    sub_state: Literal['NEEDS_APPROVAL'] = 'NEEDS_APPROVAL'


class OperationResponse(_ResponseSdkModel):
    'Full read view of an operation, its stage, exposure and receipts (FLW-011, v5.6.2 folio 446).'

    action_intent_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    action_kind: ActionKind
    approval: ApprovalHandoff | None = None
    bom_revision_digest: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    decision: Decision
    exposure: list[MoneyAmount] = Field(default_factory=list)
    next_poll_ms: int | None = Field(default=None, ge=0.0, le=60000.0)
    operation_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    original_operation_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    proposal_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    reason_codes: list[ReasonCode]
    receipts: list[ReceiptSummary] = Field(default_factory=list)
    reconciled: bool = False
    signer_invoked: bool
    stage: Stage
    sub_state: SubState | None = None
    term_cid: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')


class OperationsListResponse(_ResponseSdkModel):
    'List of operations known to the node.'

    operations: list[OperationResponse]


class ProblemDetail(_ResponseSdkModel):
    'RFC 9457 problem+json error body carrying closed error codes (v5.6.2 folio 523).'

    code: Literal['SCHEMA_INVALID', 'TOKEN_INVALID', 'CAPABILITY_MISSING', 'IDEMPOTENCY_KEY_REUSED', 'REVISION_CONFLICT', 'PROPOSAL_TOO_LARGE', 'UNSUPPORTED_APP_SCHEMA', 'QUOTA_LIMIT', 'VERIFICATION_UNAVAILABLE', 'NOT_FOUND', 'NOT_IMPLEMENTED']
    detail: str
    evidence_ref: str | None = Field(default=None, pattern='^s512:[0-9a-f]{128}$')
    instance: str | None = None
    operation_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    retryable: bool = False
    status: int = Field(ge=400, le=599)
    title: str
    type: str


class PromotionProposalResponse(_ResponseSdkModel):
    'Status of a promotion proposal and optional owner-console hand-off.'

    approval: ApprovalHandoff | None = None
    proposal_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    source_revision_digest: str = Field(pattern='^s512:[0-9a-f]{128}$')
    status: Literal['PENDING', 'NEEDS_APPROVAL', 'COMMITTED', 'REJECTED', 'CONFLICT']
    target_object_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    target_spine_class: Literal['STATE', 'PROCEDURES', 'INVARIANTS', 'NOTES']


class SealedCreateResponse(_ResponseSdkModel):
    'Outcome of a broker-checked sealed delivery request.'

    decision: Decision
    operation_id: str = Field(pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    reason_codes: list[ReasonCode]
    sealed_id: str | None = Field(default=None, pattern='^[a-z0-9][a-z0-9._:-]{0,127}$')
    signer_invoked: bool
    stage: Stage
    sub_state: SubState | None = None


__all__ = [
    'CAPABILITIES',
    'EventKind',
    'ActionKind',
    'Decision',
    'ReasonCode',
    'Stage',
    'SubState',
    'ActionLimitView',
    'AllocationLeg',
    'AppSchemaRegisterRequest',
    'AppSchemaRegisterResponse',
    'AppTermsObject',
    'ApprovalHandoff',
    'AssetLimitView',
    'BalanceEntry',
    'BomArtifact',
    'BomLimits',
    'BomRevisionRef',
    'BomRights',
    'BomRoyalty',
    'BomUnknownDependency',
    'BudgetBreakdown',
    'BundleExportRequest',
    'BundleImportReport',
    'BundleImportRequest',
    'DisputeNoticeProjection',
    'EarningsPayeeTotal',
    'EpisodeIngestRequest',
    'EpisodeIngestResponse',
    'EventVerification',
    'FrozenSliceView',
    'HealthResponse',
    'HoldOpenClaimView',
    'HoldUpdatedPayload',
    'MandateActionLimitView',
    'MandateAssetLimitView',
    'MetaResponse',
    'MoneyAmount',
    'NoticeAcceptancePayload',
    'PeerEntry',
    'PromotionProposalRequest',
    'ReceiptFinalPayload',
    'ReceiptSummary',
    'ReconcileRequest',
    'RedeliverRequest',
    'RoyaltySplitWeight',
    'SealedCreateRequest',
    'SealedOpenRequest',
    'SealedOpenResponse',
    'SpineRevisionView',
    'TermsFeeLine',
    'TermsFeeLineView',
    'TermsHoldLine',
    'TermsHoldLineView',
    'TermsHoldPreview',
    'TermsRightsDependency',
    'TermsRightsDependencyView',
    'TransferTarget',
    'AllocationResponse',
    'BalancesResponse',
    'BomDependency',
    'BomRevokedDependency',
    'DraftProposedParams',
    'EarningsResponse',
    'HoldEntry',
    'HoldUpdatedEvent',
    'MandateRequestInput',
    'MandateSummary',
    'NoticeAcceptanceEvent',
    'PeersResponse',
    'PinnedProtocolTermsView',
    'ProtocolTermsInput',
    'ReceiptFinalEvent',
    'RoyaltyPolicyResponse',
    'SpineQueryResponse',
    'UntypedAgentEvent',
    'AgentEvent',
    'BomDraftRequest',
    'BomResponse',
    'DraftIntentRequest',
    'HoldsResponse',
    'PinnedTermsResponse',
    'PrincipalResponse',
    'TermsDraftRequest',
    'EventFeedResponse',
    'BundleImportsListResponse',
    'BundleResponse',
    'DraftDecisionResponse',
    'MandateRequestResponse',
    'OperationResponse',
    'OperationsListResponse',
    'ProblemDetail',
    'PromotionProposalResponse',
    'SealedCreateResponse',
    'AppTermsObjectRead',
    'BomArtifactRead',
    'BomLimitsRead',
    'BomRevisionRefRead',
    'BomRightsRead',
    'BomRoyaltyRead',
    'BomUnknownDependencyRead',
    'BomDependencyRead',
    'BomRevokedDependencyRead',
]

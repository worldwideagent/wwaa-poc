"""Ledger sequencer (mesh, port 7200) and validator (ledger, port 7300) HTTP contracts.

Two separate surfaces on two distinct internal networks (RULINGS; reference C2
and C3 section 4):
- Sequencer (``mesh`` network, port 7200): reachable by agent nodes, watchtower,
  owner-console and inspector. Accepts signed WWAP envelopes, cold-root policy
  updates (compare-and-swap), and serves account status snapshots, checkpoints,
  Merkle inclusion proofs, account balances, holds, paged journal rows, and a
  long-poll event stream.
- Validators (``ledger`` network, port 7300): reachable ONLY by the sequencer,
  never by agent nodes. Receive proposed checkpoint blocks with their ordered
  envelopes/transactions and return a detached ``validator.signature`` vote (or
  a refusal with reason codes); apply finalised checkpoints on ``/finals``.

Wire record reuse:
- Every frozen wire body (``wwap.envelope``, ``account.policy_state``,
  ``keyset``, ``key``, ``ledger.checkpoint``, ``ledger.transaction``,
  ``vouch.receipt``, ``signature.block``, ``auth.policy_update``,
  ``client.rebind``) is validated via ``wwaa_core.types.validate``.
- Validator votes use ``wwaa_ledger.quorum.validate_validator_vote_shape`` so
  both ``production-128s`` and the labelled ``test-128f`` profile (plan ruling
  9) validate strictly against their declared profile.
- ``AccountStatusResponse`` carries every field required to construct
  ``wwaa_core.mandates.models.AccountStateSnapshot`` and ``PolicyWatermark``
  for the deterministic broker gate (``wwaa_core.broker.gate.GateSnapshot``).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
from collections.abc import Awaitable, Callable
from inspect import isawaitable
from types import TracebackType
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute, APIRouter
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    WithJsonSchema,
    model_validator,
)
from starlette.exceptions import HTTPException as StarletteHTTPException
from wwaa_core.canonical import CanonicalError, dumps, parse_index
from wwaa_core.dst import digest_text
from wwaa_core.errors import (
    BORDER_CONFLICT_CODES,
    INDETERMINATE_REASONS,
    ApiErrorCode,
    ReasonCode,
    Stage,
)
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark
from wwaa_core.merkle import MerkleProof
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.model import ASSET_PATTERN, ID_PATTERN
from wwaa_core.types.refs import ACCOUNT_REF_PATTERN
from wwaa_ledger.checkpoint import (
    COMPARTMENT_LEAF_SCHEMA,
    COMPARTMENT_MANIFEST_SCHEMA,
    FINALIZED_BLOCK_SCHEMA,
    FinalizedCheckpoint,
)
from wwaa_ledger.quorum import QuorumError, SigningProfile, validate_validator_vote_shape
from wwaa_ledger.txtypes import LedgerOp

SEQUENCER_PORT = 7200
SEQUENCER_NETWORK = "mesh"
VALIDATOR_PORT = 7300
VALIDATOR_NETWORK = "ledger"
PROBLEM_MEDIA_TYPE = "application/problem+json"

AMOUNT_PATTERN = r"^(0|[1-9][0-9]{0,19})$"
DIGEST_PATTERN = r"^s512:[0-9a-f]{128}$"
HEX32_PATTERN = r"^[0-9a-f]{64}$"
HEX64_PATTERN = r"^[0-9a-f]{128}$"
IDEMPOTENCY_KEY_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"

AmountStr = Annotated[str, StringConstraints(pattern=AMOUNT_PATTERN)]
IndexStr = Annotated[str, StringConstraints(pattern=AMOUNT_PATTERN)]
DigestStr = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
IdentStr = Annotated[str, StringConstraints(pattern=ID_PATTERN)]
AssetIdStr = Annotated[str, StringConstraints(pattern=ASSET_PATTERN)]
AccountRefStr = Annotated[str, StringConstraints(pattern=ACCOUNT_REF_PATTERN)]
Hex32Str = Annotated[str, StringConstraints(pattern=HEX32_PATTERN)]
Hex64Str = Annotated[str, StringConstraints(pattern=HEX64_PATTERN)]

SigningProfileName = Literal["production-128s", "test-128f"]
LedgerAccountKindName = Literal[
    "spendable",
    "hold",
    "lien",
    "bond_free",
    "bond_frozen",
    "commons",
    "issuer",
    "suspense",
]
LedgerHoldStateName = Literal["OPEN", "FROZEN", "SETTLED", "RELEASED", "COVERAGE_BREACH"]
# How the hold row's final status reads in the API. A status that is missing here is an error, not RELEASED.
CLOSED_LEDGER_HOLD_STATES: dict[str, LedgerHoldStateName] = {
    "settled": "SETTLED",
    "released": "RELEASED",
    "refunded": "RELEASED",
    "disposed": "RELEASED",
    "breached": "COVERAGE_BREACH",
}
PolicyUpdateRecordType = Literal["auth.policy_update", "client.rebind"]
LedgerEvidenceRecordType = Literal["wwap.envelope", "obs.cosigned", "equivocation.evidence"]
LEDGER_EVIDENCE_ENVELOPE_TYPES: frozenset[str] = frozenset(
    {"obs.cosigned", "obs.statement", "equivocation.evidence"}
)

LedgerProblemCodeName = Literal[
    "SCHEMA_INVALID",
    "TOKEN_INVALID",
    "CAPABILITY_MISSING",
    "IDEMPOTENCY_KEY_REUSED",
    "REVISION_CONFLICT",
    "PROPOSAL_TOO_LARGE",
    "UNSUPPORTED_APP_SCHEMA",
    "QUOTA_LIMIT",
    "VERIFICATION_UNAVAILABLE",
    "UNTYPED_PROPOSAL",
    "POLICY_EPOCH_CAS_CONFLICT",
    "DENIED",
    "INDETERMINATE",
    "NOT_FOUND",
    "NOT_IMPLEMENTED",
]


def _make_wire_validator(record_type: str) -> Callable[[Any], dict[str, Any]]:
    def _validate(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError(f"{record_type} must be a JSON object")
        try:
            dumps(value)
            return validate(record_type, value)
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc

    return _validate


def _wire_type(record_type: str, title: str) -> Any:
    return Annotated[
        dict[str, Any],
        AfterValidator(_make_wire_validator(record_type)),
        WithJsonSchema(
            {
                "type": "object",
                "title": title,
                "description": f"Frozen wire record {record_type}/1 validated by wwaa_core.types.validate.",
            }
        ),
    ]


WireEnvelope = _wire_type("wwap.envelope", "WwapEnvelopeRecord")
WireHoldReceipt = _wire_type("vouch.receipt", "HoldReceiptRecord")
WireSignatureBlock = _wire_type("signature.block", "SignatureBlockRecord")
WireAccountPolicyState = _wire_type("account.policy_state", "AccountPolicyStateRecord")
WireKeyset = _wire_type("keyset", "KeysetRecord")
WireKeyRecord = _wire_type("key", "KeyRecord")
WireCheckpointBlock = _wire_type("ledger.checkpoint", "CheckpointBlockRecord")
WireLedgerTransaction = _wire_type("ledger.transaction", "LedgerTransactionRecord")
WireRoyaltyAllocation = _wire_type("royalty.allocation", "RoyaltyAllocationRecord")


class _StrictLedgerModel(BaseModel):
    """Base for closed ledger service wrappers; rejects unknown keys."""

    model_config = ConfigDict(extra="forbid")


class LedgerProblemDetail(_StrictLedgerModel):
    """RFC 9457 problem+json error body for sequencer and validator listeners (spec p.470)."""

    type: str
    title: str
    status: int = Field(ge=400, le=599)
    detail: str
    instance: str | None = None
    code: LedgerProblemCodeName
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    operation_id: IdentStr | None = None
    retryable: bool = False
    evidence_ref: DigestStr | None = None


class LedgerProblemError(Exception):
    """Structured ledger error rendered as ``application/problem+json``."""

    def __init__(
        self,
        *,
        code: LedgerProblemCodeName,
        status: int,
        title: str,
        detail: str,
        reason_codes: list[ReasonCode] | tuple[ReasonCode, ...] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
        instance: str | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.title = title
        self.detail = detail
        self.reason_codes = list(reason_codes)
        self.operation_id = operation_id
        self.retryable = retryable
        self.evidence_ref = evidence_ref
        self.instance = instance
        super().__init__(detail)

    @classmethod
    def from_reason(
        cls,
        reason: ReasonCode,
        detail: str,
        *,
        operation_id: str | None = None,
        extra_reasons: list[ReasonCode] | tuple[ReasonCode, ...] = (),
        instance: str | None = None,
    ) -> LedgerProblemError:
        reasons = [reason, *[r for r in extra_reasons if r is not reason]]
        if reason in BORDER_CONFLICT_CODES:
            return cls(
                code="POLICY_EPOCH_CAS_CONFLICT",
                status=409,
                title="Policy Epoch Conflict",
                detail=detail,
                reason_codes=reasons,
                operation_id=operation_id,
                retryable=False,
                instance=instance,
            )
        if reason in INDETERMINATE_REASONS:
            return cls(
                code="INDETERMINATE",
                status=503,
                title="Indeterminate",
                detail=detail,
                reason_codes=reasons,
                operation_id=operation_id,
                retryable=True,
                instance=instance,
            )
        return cls(
            code="DENIED",
            status=403,
            title="Denied",
            detail=detail,
            reason_codes=reasons,
            operation_id=operation_id,
            retryable=False,
            instance=instance,
        )

    @classmethod
    def not_found(cls, detail: str, *, instance: str | None = None) -> LedgerProblemError:
        return cls(code="NOT_FOUND", status=404, title="Not Found", detail=detail, instance=instance)

    @classmethod
    def not_implemented(cls, name: str, *, instance: str | None = None) -> LedgerProblemError:
        return cls(
            code="NOT_IMPLEMENTED",
            status=501,
            title="Not Implemented",
            detail=f"backend method {name} is not implemented",
            instance=instance,
        )

    def to_problem(self, instance: str | None = None) -> LedgerProblemDetail:
        return LedgerProblemDetail(
            type=f"urn:wwaa-poc:problem:{self.code}",
            title=self.title,
            status=self.status,
            detail=self.detail,
            instance=self.instance or instance,
            code=self.code,
            reason_codes=list(self.reason_codes),
            operation_id=self.operation_id,
            retryable=self.retryable,
            evidence_ref=self.evidence_ref,
        )


class LedgerClientError(Exception):
    """Raised by ``SequencerClient`` and ``ValidatorClient`` on non-2xx responses."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        detail: str,
        reason_codes: tuple[ReasonCode, ...] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        problem: LedgerProblemDetail | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.detail = detail
        self.reason_codes = reason_codes
        self.operation_id = operation_id
        self.retryable = retryable
        self.problem = problem
        super().__init__(f"[{status_code} {code}] {detail}")


def _ledger_error_from_response(response: httpx.Response) -> LedgerClientError:
    problem: LedgerProblemDetail | None = None
    try:
        raw = response.json()
    except ValueError:
        raw = None
    if isinstance(raw, dict):
        try:
            problem = LedgerProblemDetail.model_validate(raw)
        except ValidationError:
            problem = None
    if problem is not None:
        return LedgerClientError(
            status_code=response.status_code,
            code=problem.code,
            detail=problem.detail,
            reason_codes=tuple(problem.reason_codes),
            operation_id=problem.operation_id,
            retryable=problem.retryable,
            problem=problem,
        )
    return LedgerClientError(
        status_code=response.status_code,
        code="HTTP_ERROR",
        detail=response.text[:256] or f"HTTP {response.status_code}",
        retryable=response.status_code in {429, 503},
    )


class SyncASGITransport(httpx.BaseTransport):
    """Synchronous ``httpx.BaseTransport`` driving an in-process FastAPI ASGI app."""

    def __init__(self, app: Any) -> None:
        self._async_transport = httpx.ASGITransport(app=app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        async def _call() -> httpx.Response:
            resp = await self._async_transport.handle_async_request(request)
            body = await resp.aread()
            await resp.aclose()
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=body,
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_call())
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _call()).result()


class MerkleProofView(_StrictLedgerModel):
    """JSON representation matching ``wwaa_core.merkle.MerkleProof.to_dict()``."""

    index: int = Field(ge=0)
    size: int = Field(ge=1)
    path_hex: list[Hex64Str]

    def to_merkle_proof(self) -> MerkleProof:
        """Convert directly into ``wwaa_core.merkle.MerkleProof``."""
        return MerkleProof.from_dict(self.model_dump(mode="json"))


class CompartmentLeafView(_StrictLedgerModel):
    """One visibility-compartment leaf matching ``wwaa_ledger.checkpoint.build_compartment_leaves``."""

    label: str = Field(min_length=1, max_length=64)
    schema_id: Literal["wwaa-poc/compartment.leaf/1"] = Field(
        default=COMPARTMENT_LEAF_SCHEMA,
        alias="schema",
    )
    revision_root: DigestStr
    blinding: Hex32Str

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class CompartmentManifestView(_StrictLedgerModel):
    """Compartment manifest matching ``wwaa_ledger.checkpoint.build_compartment_manifest``."""

    schema_id: Literal["wwaa-poc/compartment.manifest/1"] = Field(
        default=COMPARTMENT_MANIFEST_SCHEMA,
        alias="schema",
    )
    compartments: list[CompartmentLeafView]
    tx_root: DigestStr
    tx_count: IndexStr

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class FinalizedCheckpointView(_StrictLedgerModel):
    """Finalised checkpoint block matching ``wwaa_ledger.checkpoint.FinalizedCheckpoint.to_dict()``."""

    schema_id: Literal["wwaa-poc/finalized.checkpoint/1"] = Field(
        default=FINALIZED_BLOCK_SCHEMA,
        alias="schema",
    )
    status: Literal["ISSUED_FINAL"] = "ISSUED_FINAL"
    signing_profile: SigningProfileName
    body_digest: DigestStr
    tx_root: DigestStr
    compartment_manifest: CompartmentManifestView
    body: WireCheckpointBlock
    signatures: list[dict[str, Any]] = Field(min_length=1)

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _validate_votes(self) -> FinalizedCheckpointView:
        profile = SigningProfile.parse(self.signing_profile)
        validated_sigs: list[dict[str, Any]] = []
        for sig in self.signatures:
            try:
                dumps(sig)
                validated_sigs.append(validate_validator_vote_shape(sig, signing_profile=profile))
            except (SchemaError, CanonicalError, QuorumError, TypeError, ValueError) as exc:
                raise ValueError(f"invalid validator vote for {profile.value}: {exc}") from exc
        self.signatures = validated_sigs
        return self

    def to_finalized_checkpoint(self) -> FinalizedCheckpoint:
        """Convert directly into ``wwaa_ledger.checkpoint.FinalizedCheckpoint``."""
        return FinalizedCheckpoint.from_dict(self.model_dump(mode="json", by_alias=True))


class SequencerHealthResponse(_StrictLedgerModel):
    """Liveness and chain head summary for ``GET /healthz`` on the sequencer."""

    status: Literal["ok", "degraded"]
    issuer: IdentStr
    current_epoch: IndexStr
    latest_checkpoint_seq: IndexStr
    latest_checkpoint_digest: DigestStr | None = None
    validator_set_digest: DigestStr
    threshold: int = Field(ge=1, le=64)
    halted_sequence: IndexStr | None = Field(
        default=None,
        description="Checkpoint sequence at which the sequencer halted, when it has halted.",
    )
    halted_body_digest: DigestStr | None = Field(
        default=None,
        description="Digest of the block body refused at that sequence.",
    )
    halted_reason_codes: list[ReasonCode] | None = Field(
        default=None,
        description="Registry reason codes for the halt. Absent when the sequencer has not halted.",
    )


class LedgerEvidenceItem(_StrictLedgerModel):
    """Typed, strictly validated self-authenticating evidence record on ``LedgerOpRequest``.

    Accepts only frozen core records (no new record types invented):
    - ``wwap.envelope`` carrying ``obs.cosigned``, co-signed ``obs.statement``
      (at least two ``signature.block`` entries in ``att``), or
      ``equivocation.evidence`` (amendments 2 and 4).
    - ``obs.cosigned`` (co-signed observation statement with >=2 signatures).
    - ``equivocation.evidence`` (amendment 4 equivocation body, carrying
      ``first_checkpoint``/``second_checkpoint`` or
      ``first_statement``/``second_statement`` when bodies are attached).
    """

    record_type: LedgerEvidenceRecordType
    body: dict[str, Any] = Field(
        description=(
            "Frozen core record validated strictly via wwaa_core.types.validate "
            "(co-signed observation statement envelope or amendment-4 equivocation body)."
        )
    )

    @model_validator(mode="after")
    def _validate_evidence_body(self) -> LedgerEvidenceItem:
        if not isinstance(self.body, dict):
            raise ValueError(f"{self.record_type} must be a JSON object")
        try:
            dumps(self.body)
            validated = validate(self.record_type, self.body)
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid ledger evidence {self.record_type}: {exc}") from exc
        if self.record_type == "wwap.envelope":
            env_type = validated.get("type")
            if env_type not in LEDGER_EVIDENCE_ENVELOPE_TYPES:
                raise ValueError(
                    f"wwap.envelope evidence type must be one of "
                    f"{sorted(LEDGER_EVIDENCE_ENVELOPE_TYPES)}, got {env_type!r}"
                )
            if env_type == "obs.statement" and len(validated.get("att", ())) < 2:
                raise ValueError(
                    "obs.statement evidence envelope must carry at least two co-signatures in att"
                )
        self.body = validated
        return self


class LedgerOpRequest(_StrictLedgerModel):
    """Submit one ``wwap.envelope`` (with optional self-authenticating evidence) to ``POST /ledger/v1/ops``.

    An operation submitted with self-authenticating ``evidence`` (such as a
    co-signed observation envelope) and no new delegate signature (an unsigned
    ``vouch.instruction`` envelope with ``att: []``) is how a co-signed
    observation settles a hold without invoking the delegate signer again
    (ruling 15, "One place asks the delegate signer").
    """

    operation_id: IdentStr
    envelope: WireEnvelope
    evidence: list[LedgerEvidenceItem] = Field(
        default_factory=list,
        max_length=32,
        description=(
            "Optional self-authenticating evidence records (co-signed observation "
            "statement envelopes or amendment-4 equivocation bodies). Submitting a "
            "hold settlement with co-signed observation evidence and no new delegate "
            "signature is how a co-signed observation settles a hold (ruling 15)."
        ),
    )
    await_finality: bool = True
    wait_ms: int = Field(default=5000, ge=0, le=30000)


class LedgerOpResponse(_StrictLedgerModel):
    """Result of ``POST /ledger/v1/ops`` (spec p.126, p.463)."""

    operation_id: IdentStr
    status: Literal["ACCEPTED", "FINAL", "REJECTED"]
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    tx_id: IdentStr | None = None
    tx_digest: DigestStr | None = None
    receipt: WireHoldReceipt | None = None
    checkpoint_seq: IndexStr | None = None
    checkpoint_digest: DigestStr | None = None
    inclusion_proof: MerkleProofView | None = None
    fault_cost: AmountStr | None = Field(
        default=None,
        description=(
            "What a disposition that names the payee's fault has cost the payee: what its lien paid and "
            "what is still open as a claim. Null for every other operation."
        ),
    )
    replayed: bool = False


class PolicyUpdateRequest(_StrictLedgerModel):
    """Compare-and-swap cold-root policy update or client rebind (spec pp.370, 447)."""

    record_type: PolicyUpdateRecordType
    body: dict[str, Any]
    signature: WireSignatureBlock
    new_keyset: WireKeyset | None = None
    new_keys: dict[DigestStr, WireKeyRecord] = Field(default_factory=dict)
    await_finality: bool = True
    wait_ms: int = Field(default=5000, ge=0, le=30000)

    @model_validator(mode="after")
    def _validate_policy_body(self) -> PolicyUpdateRequest:
        try:
            dumps(self.body)
            self.body = validate(self.record_type, self.body)
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid {self.record_type}: {exc}") from exc
        return self


class PolicyUpdateResponse(_StrictLedgerModel):
    """Result of a compare-and-swap policy update on ``POST /ledger/v1/policy-updates``."""

    account_id: IdentStr
    policy_epoch: IndexStr
    status: Literal["ACCEPTED", "FINAL", "REJECTED"]
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    policy_state: WireAccountPolicyState | None = None
    unresolved_effects_digest: DigestStr | None = None
    checkpoint_seq: IndexStr | None = None
    checkpoint_digest: DigestStr | None = None


class LedgerOperationStatusResponse(_StrictLedgerModel):
    """Operation lookup response for ``GET /wwap/v1/operations/{operation_id}`` (spec p.101)."""

    operation_id: IdentStr
    original_operation_id: IdentStr
    status: Literal["ACCEPTED", "FINAL", "REJECTED", "UNKNOWN"]
    stage: Stage
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    tx_id: IdentStr | None = None
    receipt: WireHoldReceipt | None = None
    checkpoint_seq: IndexStr | None = None
    checkpoint_digest: DigestStr | None = None
    inclusion_proof: MerkleProofView | None = None
    fault_cost: AmountStr | None = Field(
        default=None, description="As in the answer to the operation: what an admitted fault has cost the payee."
    )


class AccountStatusResponse(_StrictLedgerModel):
    """Block-attested account policy state, enrolled keys and freshness watermark (spec p.576).

    Carries every field required to build ``wwaa_core.mandates.models.AccountStateSnapshot``,
    ``PolicyWatermark``, and ``wwaa_core.broker.gate.GateSnapshot.execution_domain_digest``.
    """

    account_id: IdentStr
    policy_state: WireAccountPolicyState
    keyset: WireKeyset
    keys: dict[DigestStr, WireKeyRecord]
    delegate_bindings: dict[IdentStr, list[DigestStr]] = Field(default_factory=dict)
    active_writer_fence: DigestStr | None = None
    active_rebind: WireEnvelope | None = None
    active_update: WireEnvelope | None = Field(
        default=None,
        description=(
            "The finalised auth.policy_update or client.rebind that set the current policy epoch, with "
            "the owner's signature. A node that missed it takes it from here. Null in the epoch of genesis."
        ),
    )
    observed_epoch: IndexStr
    max_status_age: IndexStr
    checkpoint_seq: IndexStr
    checkpoint_digest: DigestStr
    execution_domain_digest: DigestStr
    validator_set_digest: DigestStr

    def to_account_state_snapshot(self) -> AccountStateSnapshot:
        """Build the gate's ``AccountStateSnapshot`` directly from this response."""
        return AccountStateSnapshot(
            policy_state=dict(self.policy_state),
            keyset=dict(self.keyset),
            keys={k: dict(v) for k, v in self.keys.items()},
            delegate_bindings={d: frozenset(kids) for d, kids in self.delegate_bindings.items()},
            active_writer_fence=self.active_writer_fence,
        )

    def to_policy_watermark(self) -> PolicyWatermark:
        """Build the gate's ``PolicyWatermark`` directly from this response."""
        return PolicyWatermark(
            observed_epoch=parse_index(self.observed_epoch),
            max_status_age=parse_index(self.max_status_age),
            checkpoint_digest=self.checkpoint_digest,
        )


class InclusionProofResponse(_StrictLedgerModel):
    """Merkle inclusion proof for one committed leaf under a finalised checkpoint."""

    leaf_digest: DigestStr
    checkpoint_seq: IndexStr
    checkpoint_digest: DigestStr
    history_root: DigestStr
    proof: MerkleProofView


class LedgerAccountRow(_StrictLedgerModel):
    """One decaying or exempt ledger account row (``{booked, ref_epoch, live}``)."""

    account_ref: AccountRefStr
    kind: LedgerAccountKindName
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    booked: AmountStr
    ref_epoch: IndexStr
    live: AmountStr


class LedgerAccountResponse(_StrictLedgerModel):
    """Account balances view returned by ``GET /ledger/v1/accounts/{account_id}``."""

    account_id: IdentStr
    current_epoch: IndexStr
    checkpoint_seq: IndexStr
    accounts: list[LedgerAccountRow]


class LedgerFrozenSlice(_StrictLedgerModel):
    """One provisionally frozen slice on an open hold."""

    slice_id: IdentStr
    hold_id: IdentStr
    asset_id: AssetIdStr
    amount: AmountStr


class LedgerOpenClaim(_StrictLedgerModel):
    """What one account is still owed from a hold whose coverage was breached."""

    account_ref: AccountRefStr
    amount: AmountStr
    secured_amount: AmountStr = Field(
        default="0",
        description="The part of the amount that a lien or bond still secures. This ledger keeps none.",
    )


class LedgerHoldResponse(_StrictLedgerModel):
    """Single hold view returned by ``GET /ledger/v1/holds/{hold_id}``."""

    hold_id: IdentStr
    term_cid: DigestStr
    payer_account: AccountRefStr
    hold_account: AccountRefStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    principal_amount: AmountStr
    carry_amount: AmountStr
    locked_amount: AmountStr
    booked: AmountStr
    ref_epoch: IndexStr
    live_amount: AmountStr
    state: LedgerHoldStateName
    max_hold_epochs: IndexStr
    reference_amount: AmountStr | None = Field(
        default=None,
        description="What a full refund restores: the backing of the open principal without the decay.",
    )
    limit_epoch: IndexStr | None = Field(
        default=None, description="The epoch at which the default of the terms closes the undisputed part."
    )
    funded_epoch: IndexStr | None = Field(
        default=None, description="The last epoch for which the hold is funded: limit plus claim window."
    )
    frozen_slices: list[LedgerFrozenSlice] = Field(default_factory=list)
    bond_lien_released: AmountStr | None = Field(
        default=None,
        description=(
            "The amount of the payee's bond lien released when this hold reached a "
            "terminal state (HOLD_SETTLE, HOLD_RELEASE or the time-limit default), as "
            "the ledger journal computed it (wwaa_ledger HoldResult.bond_release); null "
            "while the hold is open or when the hold carried no lien."
        ),
    )
    open_claims: list[LedgerOpenClaim] = Field(
        default_factory=list,
        description=(
            "What each party is still owed when the hold closed with less than it owed (state "
            "COVERAGE_BREACH); empty otherwise. This is the unpaid part of its award. When the "
            "disposition named a fault of the payee, the payer's claim also has the part of the "
            "restitution that the lien could not pay. No operation of this ledger pays such a "
            "claim later."
        ),
    )


class RightsRecordResponse(_StrictLedgerModel):
    """One finalised public record and its verified publisher identity."""

    record_digest: DigestStr
    record_type: Literal[
        "rights.grant", "rights.license", "royalty_policy",
        "completion.attestation", "rights.utilization_event", "rights.use_receipt",
    ]
    body: dict[str, Any]
    account_id: IdentStr
    key_id: DigestStr

    @model_validator(mode="after")
    def _verify_digest(self) -> RightsRecordResponse:
        self.body = validate(self.record_type, self.body)
        if digest_text(record_digest(self.record_type, self.body)) != self.record_digest:
            raise ValueError("incorrect public record digest")
        return self


class RoyaltyAllocationResponse(_StrictLedgerModel):
    """A finalised settlement allocation, indexed by its single-use receipt."""

    allocation_digest: DigestStr
    allocation: WireRoyaltyAllocation

    @model_validator(mode="after")
    def _verify_digest(self) -> RoyaltyAllocationResponse:
        if digest_text(record_digest("royalty.allocation", self.allocation)) != self.allocation_digest:
            raise ValueError("incorrect royalty allocation digest")
        return self


class JournalEntryView(_StrictLedgerModel):
    """One sealed journal transaction row for the inspector."""

    seq: IndexStr
    checkpoint_seq: IndexStr | None = None
    recorded_epoch: IndexStr
    transaction: WireLedgerTransaction
    payer_amount: AmountStr | None = Field(
        default=None,
        description=(
            "What the payer of a hold got from this transaction as its payer: carry left over, an "
            "award, a release or a refund. A share of the rights fee that the same account earned "
            "is not in it; the postings do not say which credit is which. Null for a transaction "
            "that pays nothing out of a hold."
        ),
    )


class LedgerJournalPageResponse(_StrictLedgerModel):
    """Paged journal rows returned by ``GET /ledger/v1/journal``."""

    entries: list[JournalEntryView]
    next_after_seq: IndexStr | None = None
    has_more: bool
    sum_zero_verified: bool


class LedgerStreamEvent(_StrictLedgerModel):
    """One ordered ledger stream event returned by ``GET /ledger/v1/stream``."""

    seq: IndexStr
    event_id: IdentStr
    event_type: str = Field(min_length=1, max_length=64)
    tx_id: IdentStr | None = None
    checkpoint_seq: IndexStr | None = None
    recorded_epoch: IndexStr
    payload: dict[str, Any] = Field(default_factory=dict)


class LedgerStreamResponse(_StrictLedgerModel):
    """Long-poll response for ``GET /ledger/v1/stream``."""

    events: list[LedgerStreamEvent]
    next_cursor: str
    has_more: bool


class ValidatorHealthResponse(_StrictLedgerModel):
    """Liveness and replica head summary for ``GET /healthz`` on a validator."""

    status: Literal["ok", "degraded"]
    validator_id: IdentStr
    validator_key_id: DigestStr
    head_sequence: IndexStr
    head_digest: DigestStr | None = None
    signing_profile: SigningProfileName


class ValidatorProposalRequest(_StrictLedgerModel):
    """Proposed checkpoint block and ordered batch sent from sequencer to validator."""

    signing_profile: SigningProfileName
    execution_domain_digest: DigestStr
    body: WireCheckpointBlock
    body_digest: DigestStr
    tx_root: DigestStr
    compartment_manifest: CompartmentManifestView
    envelopes: list[WireEnvelope] = Field(default_factory=list)
    transactions: list[WireLedgerTransaction] = Field(default_factory=list)


class ValidatorProposalResponse(_StrictLedgerModel):
    """Validator's durable vote or refusal with reason codes after replica re-execution."""

    validator_id: IdentStr
    sequence: IndexStr
    body_digest: DigestStr
    signing_profile: SigningProfileName
    accepted: bool
    vote: dict[str, Any] | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    detail: str | None = None

    @model_validator(mode="after")
    def _validate_vote(self) -> ValidatorProposalResponse:
        if self.accepted:
            if self.vote is None:
                raise ValueError("accepted proposal response must include a validator vote")
            profile = SigningProfile.parse(self.signing_profile)
            try:
                dumps(self.vote)
                self.vote = validate_validator_vote_shape(self.vote, signing_profile=profile)
            except (SchemaError, CanonicalError, QuorumError, TypeError, ValueError) as exc:
                raise ValueError(f"invalid validator vote: {exc}") from exc
        else:
            if self.vote is not None:
                raise ValueError("rejected proposal response must not include a vote")
            if not self.reason_codes:
                raise ValueError("rejected proposal response must include at least one reason code")
        return self


class ValidatorFinalRequest(_StrictLedgerModel):
    """Finalised quorum-signed checkpoint delivered by sequencer to validator."""

    finalized_checkpoint: FinalizedCheckpointView


class ValidatorFinalResponse(_StrictLedgerModel):
    """Validator acknowledgement after verifying quorum and applying the finalised block."""

    validator_id: IdentStr
    sequence: IndexStr
    body_digest: DigestStr
    applied: bool
    head_sequence: IndexStr
    reason_codes: list[ReasonCode] = Field(default_factory=list)


class SequencerBackend(Protocol):
    """Protocol implemented by the ledger sequencer service (mesh, port 7200)."""

    def get_healthz(self) -> SequencerHealthResponse | Awaitable[SequencerHealthResponse]: ...

    def submit_ledger_op(
        self,
        body: LedgerOpRequest,
        *,
        idempotency_key: str,
    ) -> LedgerOpResponse | Awaitable[LedgerOpResponse]: ...

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse | Awaitable[PolicyUpdateResponse]: ...

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse | Awaitable[LedgerOperationStatusResponse]: ...

    def get_account_status(
        self,
        account_id: str,
    ) -> AccountStatusResponse | Awaitable[AccountStatusResponse]: ...

    def get_latest_checkpoint(
        self,
    ) -> FinalizedCheckpointView | Awaitable[FinalizedCheckpointView]: ...

    def get_checkpoint(
        self,
        seq: str,
    ) -> FinalizedCheckpointView | Awaitable[FinalizedCheckpointView]: ...

    def get_inclusion_proof(
        self,
        leaf_digest: str,
    ) -> InclusionProofResponse | Awaitable[InclusionProofResponse]: ...

    def get_ledger_account(
        self,
        account_id: str,
    ) -> LedgerAccountResponse | Awaitable[LedgerAccountResponse]: ...

    def get_ledger_hold(
        self,
        hold_id: str,
    ) -> LedgerHoldResponse | Awaitable[LedgerHoldResponse]: ...

    def get_rights_record(
        self, record_digest: str,
    ) -> RightsRecordResponse | Awaitable[RightsRecordResponse]: ...

    def get_royalty_allocation(
        self, use_receipt_digest: str,
    ) -> RoyaltyAllocationResponse | Awaitable[RoyaltyAllocationResponse]: ...

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse | Awaitable[LedgerJournalPageResponse]: ...

    def get_ledger_stream(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> LedgerStreamResponse | Awaitable[LedgerStreamResponse]: ...


class ValidatorBackend(Protocol):
    """Protocol implemented by each validator replica (ledger network, port 7300)."""

    def get_healthz(self) -> ValidatorHealthResponse | Awaitable[ValidatorHealthResponse]: ...

    def submit_validator_proposal(
        self,
        body: ValidatorProposalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorProposalResponse | Awaitable[ValidatorProposalResponse]: ...

    def submit_validator_final(
        self,
        body: ValidatorFinalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorFinalResponse | Awaitable[ValidatorFinalResponse]: ...


class UnimplementedSequencerBackend:
    """Default sequencer backend answering HTTP 501 problem+json for every route."""

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _unimplemented(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError(name)

        return _unimplemented


class UnimplementedValidatorBackend:
    """Default validator backend answering HTTP 501 problem+json for every route."""

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _unimplemented(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError(name)

        return _unimplemented


async def _invoke(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    result = fn(*args, **kwargs)
    if isawaitable(result):
        return await result
    return result


def _problem_json(problem: LedgerProblemDetail) -> JSONResponse:
    return JSONResponse(
        status_code=problem.status,
        content=problem.model_dump(mode="json"),
        media_type=PROBLEM_MEDIA_TYPE,
    )


def _error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {
        status: {
            "content": {
                PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/LedgerProblemDetail"}}
            }
        }
        for status in statuses
    }


def _require_idempotency_key(
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        pattern=IDEMPOTENCY_KEY_PATTERN,
        description="Idempotency key required on every ledger POST.",
    ),
) -> str:
    return idempotency_key


def _install_ledger_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(LedgerProblemError)
    async def _handle_ledger_problem(request: Request, exc: LedgerProblemError) -> JSONResponse:
        return _problem_json(exc.to_problem(instance=str(request.url.path)))

    @app.exception_handler(NotImplementedError)
    async def _handle_not_implemented(request: Request, exc: NotImplementedError) -> JSONResponse:
        err = LedgerProblemError.not_implemented(str(exc) or request.url.path, instance=str(request.url.path))
        return _problem_json(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        err = LedgerProblemError(
            code=ApiErrorCode.SCHEMA_INVALID.value,
            status=400,
            title="Schema Invalid",
            detail=f"request failed schema validation: {len(exc.errors())} error(s)",
            instance=str(request.url.path),
        )
        return _problem_json(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            err = LedgerProblemError.not_found(str(exc.detail), instance=str(request.url.path))
        else:
            err = LedgerProblemError(
                code="SCHEMA_INVALID",
                status=exc.status_code,
                title="HTTP Error",
                detail=str(exc.detail),
                instance=str(request.url.path),
            )
        return _problem_json(err.to_problem(instance=str(request.url.path)))


def create_sequencer_router(backend: SequencerBackend) -> APIRouter:
    """Create the ledger sequencer router (mesh, port 7200) bound to ``backend``."""
    router = APIRouter()
    read_errors = _error_responses(400, 404, 501, 503)
    write_errors = _error_responses(400, 403, 409, 413, 501, 503)

    @router.get(
        "/healthz",
        operation_id="get_sequencer_healthz",
        response_model=SequencerHealthResponse,
        responses=read_errors,
    )
    async def get_sequencer_healthz() -> SequencerHealthResponse:
        return await _invoke(backend.get_healthz)

    @router.post(
        "/ledger/v1/ops",
        operation_id="submit_ledger_op",
        response_model=LedgerOpResponse,
        responses=write_errors,
    )
    async def submit_ledger_op(
        body: LedgerOpRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> LedgerOpResponse:
        return await _invoke(backend.submit_ledger_op, body, idempotency_key=idempotency_key)

    @router.post(
        "/ledger/v1/policy-updates",
        operation_id="submit_policy_update",
        response_model=PolicyUpdateResponse,
        responses=write_errors,
    )
    async def submit_policy_update(
        body: PolicyUpdateRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> PolicyUpdateResponse:
        return await _invoke(backend.submit_policy_update, body, idempotency_key=idempotency_key)

    @router.get(
        "/wwap/v1/operations/{operation_id}",
        operation_id="get_ledger_operation",
        response_model=LedgerOperationStatusResponse,
        responses={
            **read_errors,
            404: {
                "description": "Operation not found, or not this account's.",
                "content": {
                    PROBLEM_MEDIA_TYPE: {
                        "schema": {"$ref": "#/components/schemas/LedgerProblemDetail"}
                    }
                },
            },
            409: {
                "description": (
                    "Ambiguous without account_id: more than one account has used this operation id."
                ),
                "content": {
                    PROBLEM_MEDIA_TYPE: {
                        "schema": {"$ref": "#/components/schemas/LedgerProblemDetail"}
                    }
                },
            },
        },
    )
    async def get_ledger_operation(
        operation_id: IdentStr,
        account_id: IdentStr | None = Query(default=None),
    ) -> LedgerOperationStatusResponse:
        """Read one operation for an account.

        404 when it is not that account's. 409 when account_id is omitted and the id is ambiguous.
        """
        return await _invoke(backend.get_ledger_operation, operation_id, account_id=account_id)

    @router.get(
        "/ledger/v1/status/{account_id}",
        operation_id="get_account_status",
        response_model=AccountStatusResponse,
        responses=read_errors,
    )
    async def get_account_status(account_id: IdentStr) -> AccountStatusResponse:
        return await _invoke(backend.get_account_status, account_id)

    # Register /latest before /{seq} so the literal segment is never captured as seq.
    @router.get(
        "/ledger/v1/checkpoints/latest",
        operation_id="get_latest_checkpoint",
        response_model=FinalizedCheckpointView,
        response_model_by_alias=True,
        responses=read_errors,
    )
    async def get_latest_checkpoint() -> FinalizedCheckpointView:
        return await _invoke(backend.get_latest_checkpoint)

    @router.get(
        "/ledger/v1/checkpoints/{seq}",
        operation_id="get_checkpoint",
        response_model=FinalizedCheckpointView,
        response_model_by_alias=True,
        responses=read_errors,
    )
    async def get_checkpoint(seq: IndexStr) -> FinalizedCheckpointView:
        return await _invoke(backend.get_checkpoint, seq)

    @router.get(
        "/ledger/v1/proofs/{leaf_digest}",
        operation_id="get_inclusion_proof",
        response_model=InclusionProofResponse,
        responses=read_errors,
    )
    async def get_inclusion_proof(leaf_digest: DigestStr) -> InclusionProofResponse:
        return await _invoke(backend.get_inclusion_proof, leaf_digest)

    @router.get(
        "/ledger/v1/accounts/{account_id}",
        operation_id="get_ledger_account",
        response_model=LedgerAccountResponse,
        responses=read_errors,
    )
    async def get_ledger_account(account_id: IdentStr) -> LedgerAccountResponse:
        return await _invoke(backend.get_ledger_account, account_id)

    @router.get(
        "/ledger/v1/holds/{hold_id}",
        operation_id="get_ledger_hold",
        response_model=LedgerHoldResponse,
        responses=read_errors,
    )
    async def get_ledger_hold(hold_id: IdentStr) -> LedgerHoldResponse:
        return await _invoke(backend.get_ledger_hold, hold_id)

    @router.get(
        "/ledger/v1/rights/{record_digest}",
        operation_id="get_rights_record",
        response_model=RightsRecordResponse,
        responses=read_errors,
    )
    async def get_rights_record(record_digest: DigestStr) -> RightsRecordResponse:
        return await _invoke(backend.get_rights_record, record_digest)

    @router.get(
        "/ledger/v1/royalties/{use_receipt_digest}",
        operation_id="get_royalty_allocation",
        response_model=RoyaltyAllocationResponse,
        responses=read_errors,
    )
    async def get_royalty_allocation(use_receipt_digest: DigestStr) -> RoyaltyAllocationResponse:
        return await _invoke(backend.get_royalty_allocation, use_receipt_digest)

    @router.get(
        "/ledger/v1/journal",
        operation_id="get_ledger_journal",
        response_model=LedgerJournalPageResponse,
        responses=read_errors,
    )
    async def get_ledger_journal(
        after_seq: IndexStr | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        op: LedgerOp | None = Query(default=None),
    ) -> LedgerJournalPageResponse:
        return await _invoke(backend.get_ledger_journal, after_seq=after_seq, limit=limit, op=op)

    @router.get(
        "/ledger/v1/stream",
        operation_id="get_ledger_stream",
        response_model=LedgerStreamResponse,
        responses=read_errors,
    )
    async def get_ledger_stream(
        cursor: str | None = Query(default=None, max_length=128),
        wait_ms: int = Query(default=0, ge=0, le=30000),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> LedgerStreamResponse:
        return await _invoke(backend.get_ledger_stream, cursor=cursor, wait_ms=wait_ms, limit=limit)

    return router


def create_validator_router(backend: ValidatorBackend) -> APIRouter:
    """Create the validator replica router (ledger network, port 7300) bound to ``backend``."""
    router = APIRouter()
    read_errors = _error_responses(400, 404, 501, 503)
    write_errors = _error_responses(400, 403, 409, 501, 503)

    @router.get(
        "/healthz",
        operation_id="get_validator_healthz",
        response_model=ValidatorHealthResponse,
        responses=read_errors,
    )
    async def get_validator_healthz() -> ValidatorHealthResponse:
        return await _invoke(backend.get_healthz)

    @router.post(
        "/validator/v1/proposals",
        operation_id="submit_validator_proposal",
        response_model=ValidatorProposalResponse,
        responses=write_errors,
    )
    async def submit_validator_proposal(
        body: ValidatorProposalRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> ValidatorProposalResponse:
        return await _invoke(backend.submit_validator_proposal, body, idempotency_key=idempotency_key)

    @router.post(
        "/validator/v1/finals",
        operation_id="submit_validator_final",
        response_model=ValidatorFinalResponse,
        responses=write_errors,
    )
    async def submit_validator_final(
        body: ValidatorFinalRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> ValidatorFinalResponse:
        return await _invoke(backend.submit_validator_final, body, idempotency_key=idempotency_key)

    return router


def create_sequencer_app(backend: SequencerBackend | None = None) -> FastAPI:
    """Create the ledger sequencer FastAPI app (docs disabled)."""
    resolved: SequencerBackend = (
        backend if backend is not None else UnimplementedSequencerBackend()
    )
    app = FastAPI(
        title="WWAA PoC Ledger Sequencer API",
        version="1.0.0",
        description="Mesh-side ledger sequencer surface (port 7200).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_sequencer_router(resolved))
    _install_ledger_error_handlers(app)
    return app


def create_validator_app(backend: ValidatorBackend | None = None) -> FastAPI:
    """Create the validator replica FastAPI app (docs disabled)."""
    resolved: ValidatorBackend = (
        backend if backend is not None else UnimplementedValidatorBackend()
    )
    app = FastAPI(
        title="WWAA PoC Ledger Validator API",
        version="1.0.0",
        description="Internal ledger-network validator proposal and finality surface (port 7300).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_validator_router(resolved))
    _install_ledger_error_handlers(app)
    return app


def live_route_table(app: FastAPI) -> dict[tuple[str, str], str]:
    """Return {(METHOD, path): operation_id} for every live HTTP route on ``app``."""
    table: dict[tuple[str, str], str] = {}

    def _record(path: str, methods: Any, op_id: str) -> None:
        for method in sorted(methods or ()):
            if method in {"HEAD", "OPTIONS"}:
                continue
            table[(method, path)] = op_id

    for entry in app.routes:
        if hasattr(entry, "effective_route_contexts"):
            for ctx in entry.effective_route_contexts():
                _record(ctx.path, ctx.methods, ctx.operation_id or ctx.name)
        elif isinstance(entry, APIRoute):
            _record(entry.path, entry.methods, entry.operation_id or entry.name)
        elif hasattr(entry, "path") and hasattr(entry, "methods"):
            _record(entry.path, entry.methods, getattr(entry, "name", ""))
    return table


def _clean_ledger_openapi(schema: dict[str, Any], *, network: str, port: int) -> dict[str, Any]:
    schema["x-wwaa-network"] = network
    schema["x-wwaa-port"] = port
    components = schema.setdefault("components", {})
    schemas = components.setdefault("schemas", {})
    schemas.pop("HTTPValidationError", None)
    schemas.pop("ValidationError", None)
    if "LedgerProblemDetail" not in schemas:
        schemas["LedgerProblemDetail"] = LedgerProblemDetail.model_json_schema(
            ref_template="#/components/schemas/{model}"
        )
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            responses = operation.get("responses", {})
            for status_key in list(responses):
                content = responses[status_key].get("content", {})
                if PROBLEM_MEDIA_TYPE in content:
                    content.pop("application/json", None)
                elif status_key == "422":
                    responses.pop("422", None)
    return schema


def export_sequencer_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for the ledger sequencer."""
    return _clean_ledger_openapi(
        create_sequencer_app().openapi(),
        network=SEQUENCER_NETWORK,
        port=SEQUENCER_PORT,
    )


def export_validator_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for a ledger validator."""
    return _clean_ledger_openapi(
        create_validator_app().openapi(),
        network=VALIDATOR_NETWORK,
        port=VALIDATOR_PORT,
    )


def serialize_openapi(schema: dict[str, Any]) -> bytes:
    """Byte-stable ASCII JSON matching ``tools/gen_schemas.py``."""
    return (json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


class _BaseLedgerClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        self._base_url = base_url.rstrip("/")
        self._owns_client = http_client is None
        headers = {"Accept": f"application/json, {PROBLEM_MEDIA_TYPE}"}
        if http_client is not None:
            self._http = http_client
            self._http.headers.update(headers)
        else:
            self._http = httpx.Client(
                base_url=self._base_url,
                headers=headers,
                timeout=timeout,
                transport=transport,
            )

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resp = self._http.request(method, path, params=params, headers=headers, json=json_body)
        if resp.status_code not in {200, 201, 202}:
            raise _ledger_error_from_response(resp)
        return resp.json()


class SequencerClient(_BaseLedgerClient):
    """Blocking typed HTTP client for ``ledger-sequencer`` (mesh, port 7200)."""

    def get_healthz(self) -> SequencerHealthResponse:
        return SequencerHealthResponse.model_validate(self._request("GET", "/healthz"))

    def submit_ledger_op(
        self,
        body: LedgerOpRequest,
        *,
        idempotency_key: str,
    ) -> LedgerOpResponse:
        return LedgerOpResponse.model_validate(
            self._request(
                "POST",
                "/ledger/v1/ops",
                headers={"Idempotency-Key": idempotency_key},
                json_body=body.model_dump(mode="json"),
            )
        )

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        return PolicyUpdateResponse.model_validate(
            self._request(
                "POST",
                "/ledger/v1/policy-updates",
                headers={"Idempotency-Key": idempotency_key},
                json_body=body.model_dump(mode="json"),
            )
        )

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse:
        path = f"/wwap/v1/operations/{quote(operation_id, safe='')}"
        params = {"account_id": account_id} if account_id is not None else None
        return LedgerOperationStatusResponse.model_validate(self._request("GET", path, params=params))

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        path = f"/ledger/v1/status/{quote(account_id, safe='')}"
        return AccountStatusResponse.model_validate(self._request("GET", path))

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        return FinalizedCheckpointView.model_validate(
            self._request("GET", "/ledger/v1/checkpoints/latest")
        )

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        path = f"/ledger/v1/checkpoints/{quote(seq, safe='')}"
        return FinalizedCheckpointView.model_validate(self._request("GET", path))

    def get_inclusion_proof(self, leaf_digest: str) -> InclusionProofResponse:
        path = f"/ledger/v1/proofs/{quote(leaf_digest, safe='')}"
        return InclusionProofResponse.model_validate(self._request("GET", path))

    def get_ledger_account(self, account_id: str) -> LedgerAccountResponse:
        path = f"/ledger/v1/accounts/{quote(account_id, safe='')}"
        return LedgerAccountResponse.model_validate(self._request("GET", path))

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        path = f"/ledger/v1/holds/{quote(hold_id, safe='')}"
        return LedgerHoldResponse.model_validate(self._request("GET", path))

    def get_rights_record(self, record_digest: str) -> RightsRecordResponse:
        path = f"/ledger/v1/rights/{quote(record_digest, safe='')}"
        result = RightsRecordResponse.model_validate(self._request("GET", path))
        if result.record_digest != record_digest:
            raise ValueError("wrong rights record returned")
        return result

    def get_royalty_allocation(self, use_receipt_digest: str) -> RoyaltyAllocationResponse:
        path = f"/ledger/v1/royalties/{quote(use_receipt_digest, safe='')}"
        result = RoyaltyAllocationResponse.model_validate(self._request("GET", path))
        if result.allocation["use_receipt_digest"] != use_receipt_digest:
            raise ValueError("wrong royalty allocation returned")
        return result

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        params: dict[str, Any] = {"limit": limit}
        if after_seq is not None:
            params["after_seq"] = after_seq
        if op is not None:
            params["op"] = op.value
        return LedgerJournalPageResponse.model_validate(
            self._request("GET", "/ledger/v1/journal", params=params)
        )

    def get_ledger_stream(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> LedgerStreamResponse:
        params: dict[str, Any] = {"wait_ms": wait_ms, "limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        return LedgerStreamResponse.model_validate(
            self._request("GET", "/ledger/v1/stream", params=params)
        )


class ValidatorClient(_BaseLedgerClient):
    """Blocking typed HTTP client for ``validator-1..3`` (ledger network, port 7300)."""

    def get_healthz(self) -> ValidatorHealthResponse:
        return ValidatorHealthResponse.model_validate(self._request("GET", "/healthz"))

    def submit_validator_proposal(
        self,
        body: ValidatorProposalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorProposalResponse:
        return ValidatorProposalResponse.model_validate(
            self._request(
                "POST",
                "/validator/v1/proposals",
                headers={"Idempotency-Key": idempotency_key},
                json_body=body.model_dump(mode="json", by_alias=True),
            )
        )

    def submit_validator_final(
        self,
        body: ValidatorFinalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorFinalResponse:
        return ValidatorFinalResponse.model_validate(
            self._request(
                "POST",
                "/validator/v1/finals",
                headers={"Idempotency-Key": idempotency_key},
                json_body=body.model_dump(mode="json", by_alias=True),
            )
        )


__all__ = [
    "LEDGER_EVIDENCE_ENVELOPE_TYPES",
    "SEQUENCER_NETWORK",
    "SEQUENCER_PORT",
    "VALIDATOR_NETWORK",
    "VALIDATOR_PORT",
    "AccountStatusResponse",
    "CompartmentLeafView",
    "CompartmentManifestView",
    "FinalizedCheckpointView",
    "InclusionProofResponse",
    "JournalEntryView",
    "LedgerAccountResponse",
    "LedgerAccountRow",
    "LedgerClientError",
    "LedgerEvidenceItem",
    "LedgerEvidenceRecordType",
    "LedgerFrozenSlice",
    "LedgerHoldResponse",
    "LedgerOpRequest",
    "LedgerOpResponse",
    "LedgerOperationStatusResponse",
    "LedgerProblemDetail",
    "LedgerProblemError",
    "LedgerStreamEvent",
    "LedgerStreamResponse",
    "MerkleProofView",
    "PolicyUpdateRequest",
    "PolicyUpdateResponse",
    "SequencerBackend",
    "SequencerClient",
    "SequencerHealthResponse",
    "SyncASGITransport",
    "UnimplementedSequencerBackend",
    "UnimplementedValidatorBackend",
    "ValidatorBackend",
    "ValidatorClient",
    "ValidatorFinalRequest",
    "ValidatorFinalResponse",
    "ValidatorHealthResponse",
    "ValidatorProposalRequest",
    "ValidatorProposalResponse",
    "create_sequencer_app",
    "create_sequencer_router",
    "create_validator_app",
    "create_validator_router",
    "export_sequencer_openapi",
    "export_validator_openapi",
    "live_route_table",
    "serialize_openapi",
]

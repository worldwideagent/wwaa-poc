"""Immutable genesis record: strict builder, strict validator, canonical bytes, digest, and loader.

Honesty note:
- The genesis record is a PoC deployment artifact (PLAN.md "Key custody" and
  "Architecture", reference C2.3, C2.6), not a WWAA v5.3 wire record. It
  contains ONLY public keys, parameters, peer endpoints, seeded procedure
  revisions, and height-zero initial ledger operations; it never contains
  secret-key material.
- Wire sub-records embedded inside genesis (``key``, ``keyset``,
  ``account.policy_state``, ``validator_set``, ``bond.terms``,
  ``module.procedure``, ``spine.bom``, ``spine.revision``, ``signature.block``,
  and ``ledger.payload.*``) are validated strictly through ``wwaa_core.types``
  and ``wwaa_ledger.quorum``.
- All five genesis domain tags are obtained directly from ``wwaa_core.dst.tag_for``
  (frozen in Amendment 2).
- Per Ruling 14 (Finding 25), height-zero payee royalty-policy acceptances
  require valid SLH-DSA-128s cold-root signatures verified via
  ``wwaa_core.crypto_pq.public.verify``; unsigned commitments are refused by
  default unless explicitly opted in via ``allow_unsigned_acceptances=True``.
"""

from __future__ import annotations

import contextlib
import copy
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import (
    CanonicalError,
    dumps,
    format_index,
    loads_strict,
    parse_amount,
    parse_hex,
    parse_index,
)
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.demurrage_q64 import ALPHA_Q, EPOCH_SECONDS, Q64_ONE
from wwaa_core.dst import (
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    DigestError,
    digest,
    digest_text,
    parse_digest_text,
    tag_for,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.holds import HOLD_RULES_VERSION
from wwaa_ledger.txtypes import EXEMPT_ACCOUNTS, PAYLOAD_TYPE, LedgerOp, account_ref

with contextlib.redirect_stdout(sys.stderr):
    from wwaa_core.crypto_pq.public import verify as pq_verify  # noqa: E402
    from wwaa_core.mandates.models import AccountStateSnapshot  # noqa: E402
    from wwaa_core.wwap import AccountSnapshot  # noqa: E402
    from wwaa_ledger.quorum import (  # noqa: E402
        QuorumError,
        SigningProfile,
        build_validator_set,
        validator_set_digest,
    )

from wwaa_services.bootstrap._pending_contract import (
    GENESIS_SCHEMA,
    GENESIS_VERSION,
)
from wwaa_services.bootstrap.pub_reader import (
    ColdDevicePublicRecord,
    PublicKeyBundle,
    PublicKeyRecord,
    PublicRecordError,
    _expected_key_lengths,
    _scan_for_secret_indicators,
)
from wwaa_services.bootstrap.seed import (
    PeerDirectory,
    PeerEndpoint,
    SeedConfig,
    SeedError,
    validate_peers,
    validate_seed,
)

# Frozen domain tags registered in wwaa_core.dst (Amendments 2 & 10).
GENESIS_DIGEST_TAG: str = tag_for("genesis")
GENESIS_EXECUTION_DOMAIN_TAG: str = tag_for("execution_domain")
GENESIS_POLICY_ROOT_TAG: str = tag_for("genesis.policy_root")
GENESIS_CHECKPOINT_ANCHOR_TAG: str = tag_for("genesis.checkpoint_anchor")
GENESIS_ACCEPTANCE_TAG: str = tag_for("genesis.acceptance")
SPINE_PAYLOAD_TAG: str = tag_for("spine.payload")
_APP_SCHEMA_TAG: str = tag_for("app_schema")

_ID_RE = re.compile(ID_PATTERN)
_MAX_GENESIS_BYTES: int = 4 * 1024 * 1024
_VALID_ROLES: frozenset[str] = frozenset({"owner", "payee", "system"})
_VALID_ACTIONS: frozenset[str] = frozenset(kind.value for kind in ActionKind)


class GenesisError(ValueError):
    """Raised when building, validating, or loading a genesis record fails."""


class HoldRulesError(GenesisError):
    """The genesis belongs to a history made under other hold rules. The text names no payload."""


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _unfreeze(value: Any) -> Any:
    """Recursively convert frozen MappingProxyType/tuple views back to fresh JSON dict/list copies."""
    if isinstance(value, Mapping):
        return {k: _unfreeze(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_unfreeze(item) for item in value]
    if isinstance(value, list):
        return [_unfreeze(item) for item in value]
    return value


def _require_exact_keys(obj: Any, expected: frozenset[str], path: str) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise GenesisError(f"{path}: expected a JSON object")
    keys = set(obj)
    unknown = sorted(keys - expected)
    if unknown:
        raise GenesisError(f"{path}: unexpected fields: {', '.join(unknown)}")
    missing = sorted(expected - keys)
    if missing:
        raise GenesisError(f"{path}: missing required fields: {', '.join(missing)}")
    return obj


def _require_ident(value: Any, path: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise GenesisError(f"{path}: invalid identifier {value!r}")
    return value


def _require_digest(value: Any, path: str) -> str:
    if not isinstance(value, str):
        raise GenesisError(f"{path}: expected s512 digest string")
    try:
        parse_digest_text(value)
    except DigestError as exc:
        raise GenesisError(f"{path}: {exc}") from exc
    return value


def _require_bool(value: Any, path: str) -> bool:
    if type(value) is not bool:
        raise GenesisError(f"{path}: expected boolean")
    return value


def _require_int(value: Any, path: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise GenesisError(f"{path}: expected integer in [{minimum}, {maximum}]")
    return value


def _validate_embedded_key_entry(
    raw_entry: Any,
    *,
    path: str,
    allowed_suites: frozenset[str],
    extra_fields: frozenset[str] = frozenset(),
) -> KeyEntry:
    expected = frozenset({"key_id", "key"}) | extra_fields
    obj = _require_exact_keys(raw_entry, expected, path)
    raw_key = obj["key"]
    if not isinstance(raw_key, Mapping):
        raise GenesisError(f"{path}.key: expected object")
    suite_id = raw_key.get("suite_id")
    if not isinstance(suite_id, str) or suite_id not in allowed_suites:
        raise GenesisError(
            f"{path}.key.suite_id: expected one of {sorted(allowed_suites)}, got {suite_id!r}"
        )
    pk_hex = raw_key.get("public_key")
    if not isinstance(pk_hex, str):
        raise GenesisError(f"{path}.key.public_key: expected hex string")
    try:
        pk_bytes = parse_hex(pk_hex)
    except CanonicalError as exc:
        raise GenesisError(f"{path}.key.public_key: {exc}") from exc
    pk_len, sk_len = _expected_key_lengths(suite_id)
    if len(pk_bytes) == sk_len or len(pk_bytes) == pk_len + sk_len:
        raise GenesisError(f"{path}.key.public_key: secret-key length detected ({len(pk_bytes)} bytes)")
    if len(pk_bytes) != pk_len:
        raise GenesisError(
            f"{path}.key.public_key: wrong length {len(pk_bytes)} for {suite_id} (expected {pk_len})"
        )
    try:
        validated_key = validate("key", dict(raw_key))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise GenesisError(f"{path}.key: {exc}") from exc
    computed_id = digest_text(record_digest("key", validated_key))
    if obj["key_id"] != computed_id:
        raise GenesisError(f"{path}.key_id: mismatch (declared {obj['key_id']!r}, computed {computed_id!r})")
    source = obj.get("source") if "source" in extra_fields else None
    label = obj.get("label") if "label" in extra_fields else None
    if source is not None and not isinstance(source, str):
        raise GenesisError(f"{path}.source: expected string")
    if label is not None and not isinstance(label, str):
        raise GenesisError(f"{path}.label: expected string")
    return KeyEntry(
        key_id=computed_id,
        suite_id=suite_id,
        public_key_hex=validated_key["public_key"],
        _key_record=MappingProxyType(validated_key),
        source=source,
        label=label,
    )


def check_hold_rules(document: Mapping[str, Any]) -> None:
    """Refuse a genesis document whose history was made under other hold rules."""
    ledger = document.get("ledger")
    found = ledger.get("hold_rules_version") if isinstance(ledger, Mapping) else None
    if type(found) is not int or found != HOLD_RULES_VERSION:
        named = "missing" if found is None else repr(found)[:20]
        raise HoldRulesError(
            f"genesis.ledger.hold_rules_version is {named}, this code has version {HOLD_RULES_VERSION}: "
            "the history was made under other hold rules and cannot be opened or replayed; "
            "start with fresh volumes (make down VOLUMES=1)"
        )


def _derive_execution_domain_digest(
    *,
    protocol_id: str,
    log_namespace: str,
    branch_id: str,
    asset_id: str,
    exponent: int,
    vset_digest: str,
) -> str:
    preimage = dumps(
        {
            "asset_id": asset_id,
            "branch_id": branch_id,
            "exponent": exponent,
            "hold_rules_version": HOLD_RULES_VERSION,
            "log_namespace": log_namespace,
            "protocol_id": protocol_id,
            "validator_set_digest": vset_digest,
        }
    )
    return digest_text(digest(GENESIS_EXECUTION_DOMAIN_TAG, preimage))


def _derive_genesis_checkpoint_digest(
    *,
    issuer: str,
    log_namespace: str,
    branch_id: str,
    initial_epoch: str,
    execution_domain_digest: str,
    vset_digest: str,
) -> str:
    preimage = dumps(
        {
            "branch_id": branch_id,
            "execution_domain_digest": execution_domain_digest,
            "initial_epoch": initial_epoch,
            "issuer": issuer,
            "log_namespace": log_namespace,
            "validator_set_digest": vset_digest,
        }
    )
    return digest_text(digest(GENESIS_CHECKPOINT_ANCHOR_TAG, preimage))


def _derive_policy_root(
    *,
    account_id: str,
    policy_epoch: str,
    keyset_commit: str,
    cold_root_key_id: str,
    execution_domain_digest: str,
) -> str:
    preimage = dumps(
        {
            "account_id": account_id,
            "cold_root_key_id": cold_root_key_id,
            "execution_domain_digest": execution_domain_digest,
            "keyset_commitment": keyset_commit,
            "policy_epoch": policy_epoch,
        }
    )
    return digest_text(digest(GENESIS_POLICY_ROOT_TAG, preimage))


def genesis_acceptance_domain_digest(
    *,
    protocol_id: str,
    log_namespace: str,
    branch_id: str,
    asset_id: str,
    exponent: int,
) -> str:
    """Return the deterministic pre-genesis execution-domain anchor for cold-root acceptances.

    Because the cold device produces genesis acceptance signatures at first start
    (before validator keys exist), this anchor binds only seed ledger parameters
    and ``stage='genesis-acceptance'`` under ``wwaa_core.dst.tag_for('execution_domain')``.
    """
    preimage = dumps(
        {
            "asset_id": asset_id,
            "branch_id": branch_id,
            "exponent": exponent,
            "log_namespace": log_namespace,
            "protocol_id": protocol_id,
            "stage": "genesis-acceptance",
        }
    )
    return digest_text(digest(GENESIS_EXECUTION_DOMAIN_TAG, preimage))


def derive_acceptance_digest(
    *,
    acceptance_id: str,
    account_id: str,
    cold_root_key_id: str,
    role: str,
    royalty_policy_ref: Mapping[str, Any],
) -> str:
    """Compute the canonical ``s512:...`` digest of one height-zero royalty acceptance."""
    preimage = dumps(
        {
            "acceptance_id": acceptance_id,
            "account_id": account_id,
            "cold_root_key_id": cold_root_key_id,
            "role": role,
            "royalty_policy_ref": dict(royalty_policy_ref),
        }
    )
    return digest_text(digest(GENESIS_ACCEPTANCE_TAG, preimage))


def _derive_acceptance_digest(
    *,
    acceptance_id: str,
    account_id: str,
    cold_root_key_id: str,
    role: str,
    royalty_policy_ref: Mapping[str, Any],
) -> str:
    return derive_acceptance_digest(
        acceptance_id=acceptance_id,
        account_id=account_id,
        cold_root_key_id=cold_root_key_id,
        role=role,
        royalty_policy_ref=royalty_policy_ref,
    )


@dataclass(frozen=True, slots=True)
class AcceptanceSigningMaterial:
    """Key-free preimage and ``signed.context`` a cold device signs at first start."""

    acceptance_id: str
    account_id: str
    cold_root_key_id: str
    acceptance_digest: str
    _signed_context: Mapping[str, Any]

    @property
    def signed_context(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``signed.context`` to sign."""
        return _unfreeze(self._signed_context)


def build_acceptance_signing_material(
    seed: SeedConfig | Mapping[str, Any],
    cold_record: ColdDevicePublicRecord,
    *,
    nonces: Mapping[str, str] | None = None,
) -> tuple[AcceptanceSigningMaterial, ...]:
    """Build deterministic ``signed.context`` records for every seed royalty acceptance.

    Key-free helper shared by cold-device startup signing and tests so both
    sides construct the exact ``signed.context`` that ``build_genesis`` and
    ``validate_genesis`` verify.
    """
    seed_cfg = validate_seed(seed) if isinstance(seed, Mapping) else seed
    acct_map = seed_cfg.account_map()
    init_epoch_str = format_index(seed_cfg.ledger.initial_epoch)
    init_policy_epoch_str = format_index(seed_cfg.ledger.initial_policy_epoch)
    acc_domain = genesis_acceptance_domain_digest(
        protocol_id=seed_cfg.protocol_id,
        log_namespace=seed_cfg.ledger.log_namespace,
        branch_id=seed_cfg.ledger.branch_id,
        asset_id=seed_cfg.ledger.asset_id,
        exponent=seed_cfg.ledger.exponent,
    )

    out: list[AcceptanceSigningMaterial] = []
    for acc in sorted(seed_cfg.royalty_acceptances, key=lambda a: a.acceptance_id):
        policy_ref = {
            "policy_id": acc.policy_id,
            "publisher_account_id": acc.publisher_account_id,
            "fee_amount": acc.fee_amount,
            "granted_actions": list(acc.granted_actions),
            "denied_rights": list(acc.denied_rights),
            "fee_split": [
                {"payee_account_id": row.payee_account_id, "basis_points": row.basis_points}
                for row in acc.fee_split
            ],
            "pool_account_id": acc.pool_account_id,
            "pool_split": [
                {"payee_account_id": row.payee_account_id, "basis_points": row.basis_points}
                for row in acc.pool_split
            ],
            "cascade": acc.cascade,
        }
        for accepting_acct in sorted(acc.accepting_accounts):
            seed_acct = acct_map[accepting_acct]
            if seed_acct.runtime_id is not None:
                raise GenesisError(
                    f"acceptance signing helper supports payee-only accounts; {accepting_acct!r} binds a runtime"
                )
            cold_key = cold_record.owners.get(accepting_acct)
            if cold_key is None:
                raise GenesisError(
                    f"missing cold-root public key for accepting account {accepting_acct!r}"
                )
            keyset = validate(
                "keyset",
                {
                    "schema": "wwaa-poc/keyset/1",
                    "account_id": accepting_acct,
                    "policy_epoch": init_policy_epoch_str,
                    "delegate_key_ids": [],
                    "adjudicator_key_ids": [],
                    "kem_key_id": None,
                    "cold_root_key_id": cold_key.key_id,
                },
            )
            kset_commit = digest_text(record_digest("keyset", keyset))
            acc_item_id = f"{acc.acceptance_id}:{accepting_acct}"
            acc_digest = derive_acceptance_digest(
                acceptance_id=acc_item_id,
                account_id=accepting_acct,
                cold_root_key_id=cold_key.key_id,
                role=seed_acct.role,
                royalty_policy_ref=policy_ref,
            )
            nonce_hex = (
                nonces[acc_item_id]
                if nonces is not None and acc_item_id in nonces
                else digest(GENESIS_ACCEPTANCE_TAG, acc_digest.encode("ascii"))[:16].hex()
            )
            ctx = validate(
                "signed.context",
                {
                    "schema": "wwaa-poc/signed.context/1",
                    "protocol_id": seed_cfg.protocol_id,
                    "profile_version": "1",
                    "suite_id": SUITE_SLH_DSA_128S,
                    "execution_domain_digest": acc_domain,
                    "account_id": accepting_acct,
                    "policy_epoch": init_policy_epoch_str,
                    "authority_id": accepting_acct,
                    "purpose": SignPurpose.APPROVAL.value,
                    "audience": acc.publisher_account_id,
                    "operation_id": f"genesis-acceptance:{acc_item_id}",
                    "nonce": nonce_hex,
                    "validity_and_fence": {
                        "not_before": init_epoch_str,
                        "expires_at": init_epoch_str,
                        "writer_fence": None,
                    },
                    "keyset_commitment": kset_commit,
                    "payload_digest": acc_digest,
                },
            )
            out.append(
                AcceptanceSigningMaterial(
                    acceptance_id=acc_item_id,
                    account_id=accepting_acct,
                    cold_root_key_id=cold_key.key_id,
                    acceptance_digest=acc_digest,
                    _signed_context=_freeze(ctx),
                )
            )
    return tuple(out)


def _verify_acceptance_signature(
    raw_sig: Any,
    *,
    path: str,
    acceptance_id: str,
    account_id: str,
    publisher_account_id: str,
    cold_key: KeyEntry | PublicKeyRecord,
    policy_epoch: str,
    keyset_commitment: str,
    acceptance_digest: str,
    expected_domain_digest: str,
) -> dict[str, Any]:
    """Validate and cryptographically verify a cold-root 128s genesis acceptance signature."""
    try:
        sig_block = validate("signature.block", dict(raw_sig))
    except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
        raise GenesisError(f"{path}.signature: {exc}") from exc

    sig_ctx = sig_block["ctx"]
    expected_op_id = f"genesis-acceptance:{acceptance_id}"
    if (
        sig_block["alg"] != SUITE_SLH_DSA_128S
        or sig_block["key_id"] != cold_key.key_id
        or sig_ctx["suite_id"] != SUITE_SLH_DSA_128S
        or sig_ctx["purpose"] != SignPurpose.APPROVAL.value
        or sig_ctx["account_id"] != account_id
        or sig_ctx["authority_id"] != account_id
        or sig_ctx["audience"] != publisher_account_id
        or sig_ctx["policy_epoch"] != policy_epoch
        or sig_ctx["operation_id"] != expected_op_id
        or sig_ctx["keyset_commitment"] != keyset_commitment
        or sig_ctx["execution_domain_digest"] != expected_domain_digest
        or sig_ctx["payload_digest"] != acceptance_digest
    ):
        raise GenesisError(
            f"{path}.signature: signed context does not match genesis acceptance bindings"
        )

    ok = pq_verify(
        SUITE_SLH_DSA_128S,
        bytes.fromhex(cold_key.public_key_hex),
        dumps(sig_ctx),
        bytes.fromhex(sig_block["sig"]),
    )
    if not ok:
        raise GenesisError(
            f"{path}.signature: cold-root SLH-DSA-128s signature verification failed"
        )
    return sig_block


def _derive_procedure_code_digest(content: Mapping[str, Any]) -> str:
    return digest_text(digest(_APP_SCHEMA_TAG, dumps(_unfreeze(content))))


def _derive_spine_payload_digest(payload: Mapping[str, Any]) -> str:
    return digest_text(digest(SPINE_PAYLOAD_TAG, dumps(_unfreeze(payload))))


def _build_procedure_revision_payload(
    *,
    procedure: Mapping[str, Any],
    procedure_digest: str,
    bom: Mapping[str, Any],
    content: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "bom": _unfreeze(bom),
        "content": _unfreeze(content),
        "procedure": _unfreeze(procedure),
        "procedure_digest": procedure_digest,
    }


@dataclass(frozen=True, slots=True)
class KeyEntry:
    """One validated public key inside genesis."""

    key_id: str
    suite_id: str
    public_key_hex: str
    _key_record: Mapping[str, Any]
    source: str | None = None
    label: str | None = None

    @property
    def key_record(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``key`` wire record."""
        return _unfreeze(self._key_record)


@dataclass(frozen=True, slots=True)
class ValidatorMember:
    """One enrolled validator in the height-zero validator set."""

    validator_id: str
    key_id: str
    key: KeyEntry


@dataclass(frozen=True, slots=True)
class ValidatorConfig:
    """Height-zero validator set, threshold, signing profile, and digest."""

    threshold: int
    signing_profile: SigningProfile
    _validator_set: Mapping[str, Any]
    validator_set_digest: str
    members: tuple[ValidatorMember, ...]

    @property
    def validator_set(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``validator_set`` wire record."""
        return _unfreeze(self._validator_set)


@dataclass(frozen=True, slots=True)
class LedgerConfig:
    """Ledger asset, demurrage index, and height-zero domain parameters."""

    asset_id: str
    exponent: int
    alpha_q: int
    initial_index_q: int
    hold_rules_version: int
    epoch_seconds: int
    initial_epoch: int
    initial_policy_epoch: int
    log_namespace: str
    branch_id: str
    issuer: str
    execution_domain_digest: str
    genesis_checkpoint_digest: str


@dataclass(frozen=True, slots=True)
class RuntimeEntry:
    """One protocol runtime (active or standby) and its hot public keys."""

    runtime_id: str
    node_id: str
    signer_id: str
    label: str
    owner_account_id: str | None
    delegate_key: KeyEntry
    adjudicator_key: KeyEntry
    kem_key: KeyEntry

    @property
    def delegate_key_id(self) -> str:
        """Return the ``s512:...`` key id of this runtime signer's delegate key."""
        return self.delegate_key.key_id

    @property
    def is_standby(self) -> bool:
        """True when this runtime has no owner account binding at genesis."""
        return self.owner_account_id is None


@dataclass(frozen=True, slots=True)
class SeededProcedure:
    """One genesis-seeded ``PROCEDURES`` revision for a publisher account (Ruling 13)."""

    procedure_id: str
    revision: int
    publisher_authority_id: str
    procedure_digest: str
    bom_revision_digest: str
    code_digest: str
    revision_id: str
    _procedure: Mapping[str, Any]
    _bom: Mapping[str, Any]
    _content: Mapping[str, Any]
    _revision_header: Mapping[str, Any]

    @property
    def procedure(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``module.procedure`` record."""
        return _unfreeze(self._procedure)

    @property
    def bom(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``spine.bom`` record."""
        return _unfreeze(self._bom)

    @property
    def content(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the canonical procedure content object."""
        return _unfreeze(self._content)

    @property
    def revision_header(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ``spine.revision`` header (``PROCEDURES``)."""
        return _unfreeze(self._revision_header)

    @property
    def revision_payload(self) -> dict[str, Any]:
        """Return the canonical SPINE revision payload whose digest matches ``revision_header['payload_digest']``."""
        return _build_procedure_revision_payload(
            procedure=self.procedure,
            procedure_digest=self.procedure_digest,
            bom=self.bom,
            content=self.content,
        )


@dataclass(frozen=True, slots=True)
class AccountEntry:
    """One owner, payee-only, or system account in genesis."""

    account_id: str
    label: str
    role: str
    exempt: bool
    policy_epoch: int | None
    runtime_id: str | None
    node_id: str | None
    cold_root_key: KeyEntry | None
    delegate_keys: tuple[KeyEntry, ...]
    adjudicator_keys: tuple[KeyEntry, ...]
    kem_key: KeyEntry | None
    _keyset: Mapping[str, Any] | None
    keyset_commitment: str | None
    active_policy_root: str | None
    _policy_state: Mapping[str, Any] | None
    delegate_labels: Mapping[str, str] = MappingProxyType({})
    seeded_procedures: tuple[SeededProcedure, ...] = ()

    @property
    def keyset(self) -> dict[str, Any] | None:
        """Return a fresh mutable copy of the validated ``keyset`` wire record, or ``None``."""
        return None if self._keyset is None else _unfreeze(self._keyset)

    @property
    def policy_state(self) -> dict[str, Any] | None:
        """Return a fresh mutable copy of the validated ``account.policy_state`` record, or ``None``."""
        return None if self._policy_state is None else _unfreeze(self._policy_state)


@dataclass(frozen=True, slots=True)
class InitialLedgerOp:
    """One typed height-zero ledger operation ready for journal application."""

    idem_key: str
    principal_id: str
    op: LedgerOp
    payload_type: str
    _payload: Mapping[str, Any]
    payload_digest: str

    @property
    def payload(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the validated ledger operation payload."""
        return _unfreeze(self._payload)


@dataclass(frozen=True, slots=True)
class InitialAcceptance:
    """One height-zero royalty-policy acceptance bound to (and signed by) a payee cold root."""

    acceptance_id: str
    account_id: str
    cold_root_key_id: str
    role: str
    royalty_policy_ref: Mapping[str, Any]
    acceptance_digest: str
    _signature: Mapping[str, Any] | None = None

    @property
    def signature_block(self) -> dict[str, Any] | None:
        """Return a fresh mutable copy of the verified cold-root ``signature.block``, or ``None``."""
        return None if self._signature is None else _unfreeze(self._signature)

    @property
    def signed(self) -> bool:
        """True when this acceptance carries a verified SLH-DSA-128s cold-root signature."""
        return self._signature is not None


@dataclass(frozen=True, slots=True)
class DemoFlags:
    """Explicit demo/test configuration flags recorded in genesis."""

    hooks_enabled: bool
    redteam_enabled: bool
    signing_profile: str
    unsigned_acceptances_allowed: bool = False


@dataclass(frozen=True, slots=True)
class Genesis:
    """Immutable, strictly validated genesis record loaded by every protocol service."""

    schema: str
    version: int
    protocol_id: str
    demo_only: bool
    ledger: LedgerConfig
    validators: ValidatorConfig
    runtimes: Mapping[str, RuntimeEntry]
    accounts: Mapping[str, AccountEntry]
    peers: PeerDirectory
    initial_bond_terms: Mapping[str, Mapping[str, Any]]
    initial_ledger_ops: tuple[InitialLedgerOp, ...]
    initial_acceptances: tuple[InitialAcceptance, ...]
    demo_flags: DemoFlags
    raw: Mapping[str, Any]
    canonical_bytes: bytes
    digest_bytes: bytes
    digest_text: str

    def account(self, account_id: str) -> AccountEntry:
        """Return the ``AccountEntry`` for ``account_id`` or raise ``KeyError``."""
        return self.accounts[account_id]

    def owner_accounts(self) -> tuple[AccountEntry, ...]:
        """Return all owner accounts sorted by ``account_id``."""
        return tuple(acct for acct in self.accounts.values() if acct.role == "owner")

    def payee_accounts(self) -> tuple[AccountEntry, ...]:
        """Return all payee-only accounts sorted by ``account_id``."""
        return tuple(acct for acct in self.accounts.values() if acct.role == "payee")

    def system_accounts(self) -> tuple[AccountEntry, ...]:
        """Return all exempt system accounts sorted by ``account_id``."""
        return tuple(acct for acct in self.accounts.values() if acct.role == "system")

    def runtime(self, runtime_id: str) -> RuntimeEntry:
        """Return the ``RuntimeEntry`` for ``runtime_id`` or raise ``KeyError``."""
        return self.runtimes[runtime_id]

    def runtime_for_node(self, node_id: str) -> RuntimeEntry:
        """Return the ``RuntimeEntry`` serving ``node_id`` or raise ``KeyError``."""
        for rt in self.runtimes.values():
            if rt.node_id == node_id:
                return rt
        raise KeyError(f"unknown node_id {node_id!r}")

    def account_for_runtime(self, runtime_id: str) -> AccountEntry | None:
        """Return the owner account currently bound to ``runtime_id``, or ``None`` if standby."""
        rt = self.runtimes[runtime_id]
        if rt.owner_account_id is None:
            return None
        return self.accounts[rt.owner_account_id]

    def validator(self, validator_id: str) -> ValidatorMember:
        """Return the ``ValidatorMember`` for ``validator_id`` or raise ``KeyError``."""
        for member in self.validators.members:
            if member.validator_id == validator_id:
                return member
        raise KeyError(f"unknown validator_id {validator_id!r}")

    def validator_keys_by_id(self) -> dict[str, dict[str, Any]]:
        """Return ``{key_id: validated_key_dict}`` ready for ``wwaa_ledger.quorum.verify_quorum``."""
        return {member.key_id: dict(member.key.key_record) for member in self.validators.members}

    def peer_for_node(self, node_id: str) -> PeerEndpoint:
        """Return the configured mesh peer endpoint for ``node_id``."""
        return self.peers.nodes[node_id]

    def peer_for_validator(self, validator_id: str) -> PeerEndpoint:
        """Return the configured ledger-network endpoint for ``validator_id``."""
        return self.peers.validators[validator_id]

    def ledger_issuer(self) -> str:
        """Return the ledger issuer identifier declared in genesis (Ruling 16)."""
        return self.ledger.issuer

    def delegate_keys_by_label(self, account_id: str) -> Mapping[str, str]:
        """Return an immutable ``{delegate_label: key_id}`` mapping for ``account_id`` (Ruling 16)."""
        return self.accounts[account_id].delegate_labels

    def delegate_key_id(self, account_id: str, label: str) -> str:
        """Return the ``s512:...`` delegate ``key_id`` bound to ``label`` on ``account_id``."""
        return self.accounts[account_id].delegate_labels[label]

    def cold_roots_for_account(self, account_id: str) -> tuple[KeyEntry, ...]:
        """Return the enrolled cold-root ``KeyEntry`` tuple for ``account_id`` (empty if none/unknown)."""
        acct = self.accounts.get(account_id)
        if acct is None or acct.cold_root_key is None:
            return ()
        return (acct.cold_root_key,)

    def is_runtime_delegate_key(self, runtime_id: str, key_id: str) -> bool:
        """Return ``True`` iff ``key_id`` is the delegate key of ``runtime_id`` (active or standby)."""
        rt = self.runtimes.get(runtime_id)
        if rt is None:
            return False
        return rt.delegate_key.key_id == key_id

    def seeded_procedures_for_account(self, account_id: str) -> tuple[SeededProcedure, ...]:
        """Return genesis-seeded ``PROCEDURES`` revisions for ``account_id`` (empty if none/unknown)."""
        acct = self.accounts.get(account_id)
        if acct is None:
            return ()
        return acct.seeded_procedures

    def all_keys_for_account(self, account_id: str) -> dict[str, dict[str, Any]]:
        """Return ``{key_id: validated_key_dict}`` for every key enrolled on ``account_id``."""
        acct = self.accounts[account_id]
        keys: dict[str, dict[str, Any]] = {}
        if acct.cold_root_key is not None:
            keys[acct.cold_root_key.key_id] = dict(acct.cold_root_key.key_record)
        for entry in acct.delegate_keys:
            keys[entry.key_id] = dict(entry.key_record)
        for entry in acct.adjudicator_keys:
            keys[entry.key_id] = dict(entry.key_record)
        if acct.kem_key is not None:
            keys[acct.kem_key.key_id] = dict(acct.kem_key.key_record)
        return keys

    def gate_snapshot(self, account_id: str) -> AccountStateSnapshot:
        """Build the height-zero ``wwaa_core.mandates.models.AccountStateSnapshot`` for ``account_id``."""
        acct = self.accounts[account_id]
        if acct.policy_state is None or acct.keyset is None:
            raise GenesisError(f"account {account_id!r} has no keyset or policy state")
        return AccountStateSnapshot(
            policy_state=dict(acct.policy_state),
            keyset=dict(acct.keyset),
            keys=self.all_keys_for_account(account_id),
            delegate_bindings=dict(self.delegate_keys_by_label(account_id)),
            active_writer_fence=None,
        )

    def envelope_snapshot(self, account_id: str, *, stale: bool = False) -> AccountSnapshot:
        """Build the height-zero ``wwaa_core.wwap.AccountSnapshot`` for ``account_id``."""
        acct = self.accounts[account_id]
        if acct.policy_state is None or acct.keyset is None:
            raise GenesisError(f"account {account_id!r} has no keyset or policy state")
        return AccountSnapshot(
            policy_state=dict(acct.policy_state),
            keyset=dict(acct.keyset),
            keys=self.all_keys_for_account(account_id),
            stale=stale,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh mutable copy of the canonical genesis JSON object."""
        return copy.deepcopy(loads_strict(self.canonical_bytes, reject_noncanonical=True))


def _public_key_entry_dict(
    rec: PublicKeyRecord,
    *,
    source: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "key_id": rec.key_id,
        "key": dict(rec.key),
    }
    if source is not None:
        out["source"] = source
    if label is not None:
        out["label"] = label
    return out


def _build_delegate_labels_from_entries(
    *,
    runtime_id: str | None,
    node_id: str | None,
    delegate_entries: list[dict[str, Any]] | tuple[KeyEntry, ...],
    path: str,
) -> dict[str, str]:
    """Build ``{delegate_label: key_id}`` and fail closed if any label maps to two keys."""
    labels: dict[str, str] = {}

    def _bind(lbl: str, kid: str) -> None:
        existing = labels.get(lbl)
        if existing is not None and existing != kid:
            raise GenesisError(
                f"{path}: delegate label {lbl!r} maps to multiple keys ({existing} vs {kid})"
            )
        labels[lbl] = kid

    seen_declared_labels: set[str] = set()
    for entry in delegate_entries:
        if isinstance(entry, KeyEntry):
            source = entry.source
            label = entry.label
            kid = entry.key_id
        else:
            source = entry.get("source")
            label = entry.get("label")
            kid = entry["key_id"]
        if source == "runtime":
            if runtime_id is not None:
                _bind(runtime_id, kid)
                _bind(f"delegate-{runtime_id}", kid)
            if node_id is not None:
                _bind(node_id, kid)
            if label is not None:
                if label in seen_declared_labels:
                    raise GenesisError(f"{path}: duplicate delegate label {label!r}")
                seen_declared_labels.add(label)
                _bind(label, kid)
        elif source == "extra_delegate":
            if not label:
                raise GenesisError(f"{path}: extra_delegate entry requires a non-empty label")
            if label in seen_declared_labels or (label in labels and labels[label] != kid):
                raise GenesisError(
                    f"{path}: delegate label {label!r} collides with an existing delegate label"
                )
            seen_declared_labels.add(label)
            _bind(label, kid)
        else:
            raise GenesisError(f"{path}: unsupported delegate source {source!r}")
    return dict(sorted(labels.items()))


def _build_seeded_procedure_entry(
    *,
    procedure_id: str,
    revision: str,
    publisher_account_id: str,
    compartment: str,
    purpose: str,
    bom_id: str,
    bom_revision: str,
    contributors: list[dict[str, Any]],
    content: Mapping[str, Any],
    observer_policy_digest: str,
    initial_epoch_str: str,
) -> dict[str, Any]:
    """Build one canonical genesis-seeded ``PROCEDURES`` entry using frozen core validators."""
    canon_content = loads_strict(dumps(_unfreeze(content)), reject_noncanonical=True)
    code_digest = _derive_procedure_code_digest(canon_content)
    bom = validate(
        "spine.bom",
        {
            "schema": "wwaa-poc/spine.bom/1",
            "tenant": publisher_account_id,
            "bom_id": bom_id,
            "bom_revision": bom_revision,
            "supersedes_manifest_digest": None,
            "artifact": {
                "kind": "PROCEDURE",
                "object_id": procedure_id,
                "revision_id": f"rev-{revision}",
                "digest": code_digest,
            },
            "observer_policy_digest": observer_policy_digest,
            "evidence_graph_root": code_digest,
            "evidence_as_of_position": "0",
            "evidence_at": initial_epoch_str,
            "limits": {
                "max_depth": "1",
                "max_nodes": str(len(contributors)),
                "max_edges": str(len(contributors)),
                "cycle_rule": "REJECT",
            },
            "dependencies": [],
            "unknown_dependencies": [],
            "revoked_dependencies": [],
            "completeness_label": "COMPLETE_FOR_DECLARED_CLOSURE",
            "contributors": contributors,
        },
    )
    bom_digest = digest_text(record_digest("spine.bom", bom))
    procedure = validate(
        "module.procedure",
        {
            "schema": "wwaa-poc/module.procedure/1",
            "procedure_id": procedure_id,
            "revision": revision,
            "publisher_authority_id": publisher_account_id,
            "bom_revision_digest": bom_digest,
            "code_digest": code_digest,
        },
    )
    proc_digest = digest_text(record_digest("module.procedure", procedure))
    rev_payload = _build_procedure_revision_payload(
        procedure=procedure,
        procedure_digest=proc_digest,
        bom=bom,
        content=canon_content,
    )
    rev_payload_digest = _derive_spine_payload_digest(rev_payload)
    revision_header = validate(
        "spine.revision",
        {
            "schema": "wwaa-poc/spine.revision/1",
            "object_id": procedure_id,
            "spine_class": "PROCEDURES",
            "compartment": compartment,
            "purpose": purpose,
            "author_principal": publisher_account_id,
            "license_digest": None,
            "policy_revision": None,
            "supersedes": None,
            "valid_from": initial_epoch_str,
            "valid_to": None,
            "payload_digest": rev_payload_digest,
            "source_episode_digest": None,
        },
    )
    revision_id = digest_text(record_digest("spine.revision", revision_header))
    return {
        "procedure": procedure,
        "procedure_digest": proc_digest,
        "bom": bom,
        "bom_revision_digest": bom_digest,
        "content": canon_content,
        "revision_header": revision_header,
        "revision_id": revision_id,
    }


def _validate_seeded_procedure_entry(
    raw_entry: Any,
    *,
    path: str,
    account_id: str,
    expected_policy_root: str,
    initial_epoch_str: str,
) -> SeededProcedure:
    obj = _require_exact_keys(
        raw_entry,
        frozenset(
            {
                "procedure",
                "procedure_digest",
                "bom",
                "bom_revision_digest",
                "content",
                "revision_header",
                "revision_id",
            }
        ),
        path,
    )
    raw_content = obj["content"]
    if not isinstance(raw_content, Mapping) or not raw_content:
        raise GenesisError(f"{path}.content: expected non-empty JSON object")
    canon_content = loads_strict(dumps(_unfreeze(raw_content)), reject_noncanonical=True)
    expected_code_digest = _derive_procedure_code_digest(canon_content)

    try:
        validated_bom = validate("spine.bom", dict(obj["bom"]))
    except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
        raise GenesisError(f"{path}.bom: {exc}") from exc
    if validated_bom["tenant"] != account_id:
        raise GenesisError(f"{path}.bom.tenant must equal {account_id!r}")
    if validated_bom["artifact"]["kind"] != "PROCEDURE":
        raise GenesisError(f"{path}.bom.artifact.kind must be 'PROCEDURE'")
    if validated_bom["artifact"]["digest"] != expected_code_digest:
        raise GenesisError(f"{path}.bom.artifact.digest mismatch")
    if validated_bom["observer_policy_digest"] != expected_policy_root:
        raise GenesisError(f"{path}.bom.observer_policy_digest mismatch")
    computed_bom_digest = digest_text(record_digest("spine.bom", validated_bom))
    if obj["bom_revision_digest"] != computed_bom_digest:
        raise GenesisError(f"{path}.bom_revision_digest mismatch")

    try:
        validated_proc = validate("module.procedure", dict(obj["procedure"]))
    except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
        raise GenesisError(f"{path}.procedure: {exc}") from exc
    if validated_proc["publisher_authority_id"] != account_id:
        raise GenesisError(f"{path}.procedure.publisher_authority_id must equal {account_id!r}")
    if validated_proc["bom_revision_digest"] != computed_bom_digest:
        raise GenesisError(f"{path}.procedure.bom_revision_digest mismatch")
    if validated_proc["code_digest"] != expected_code_digest:
        raise GenesisError(f"{path}.procedure.code_digest mismatch")
    if validated_bom["artifact"]["object_id"] != validated_proc["procedure_id"]:
        raise GenesisError(f"{path}.bom.artifact.object_id must match procedure_id")
    computed_proc_digest = digest_text(record_digest("module.procedure", validated_proc))
    if obj["procedure_digest"] != computed_proc_digest:
        raise GenesisError(f"{path}.procedure_digest mismatch")

    try:
        validated_hdr = validate("spine.revision", dict(obj["revision_header"]))
    except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
        raise GenesisError(f"{path}.revision_header: {exc}") from exc
    if validated_hdr["spine_class"] != "PROCEDURES":
        raise GenesisError(f"{path}.revision_header.spine_class must be 'PROCEDURES'")
    if validated_hdr["object_id"] != validated_proc["procedure_id"]:
        raise GenesisError(f"{path}.revision_header.object_id must match procedure_id")
    if validated_hdr["author_principal"] != account_id:
        raise GenesisError(f"{path}.revision_header.author_principal must equal {account_id!r}")
    if validated_hdr["valid_from"] != initial_epoch_str:
        raise GenesisError(f"{path}.revision_header.valid_from must equal ledger.initial_epoch")
    expected_rev_payload = _build_procedure_revision_payload(
        procedure=validated_proc,
        procedure_digest=computed_proc_digest,
        bom=validated_bom,
        content=canon_content,
    )
    expected_rev_payload_digest = _derive_spine_payload_digest(expected_rev_payload)
    if validated_hdr["payload_digest"] != expected_rev_payload_digest:
        raise GenesisError(f"{path}.revision_header.payload_digest mismatch")
    computed_rev_id = digest_text(record_digest("spine.revision", validated_hdr))
    if obj["revision_id"] != computed_rev_id:
        raise GenesisError(f"{path}.revision_id mismatch")

    return SeededProcedure(
        procedure_id=validated_proc["procedure_id"],
        revision=parse_index(validated_proc["revision"]),
        publisher_authority_id=account_id,
        procedure_digest=computed_proc_digest,
        bom_revision_digest=computed_bom_digest,
        code_digest=expected_code_digest,
        revision_id=computed_rev_id,
        _procedure=_freeze(validated_proc),
        _bom=_freeze(validated_bom),
        _content=_freeze(canon_content),
        _revision_header=_freeze(validated_hdr),
    )


def build_genesis(
    seed: SeedConfig | Mapping[str, Any],
    public_bundle: PublicKeyBundle,
    peers: PeerDirectory | Mapping[str, Any],
    *,
    demo_hooks: bool = False,
    signing_profile: SigningProfile | str = SigningProfile.PRODUCTION_128S,
    allow_unsigned_acceptances: bool = False,
) -> Genesis:
    """Deterministically build and strictly validate a height-zero ``Genesis`` record.

    All cryptographic keys are read strictly from ``public_bundle`` (never
    generated or touched as secrets). Peer addresses come solely from ``peers``.
    Per Ruling 14 (Finding 25), height-zero acceptances require valid cold-root
    128s signatures unless ``allow_unsigned_acceptances=True`` is explicitly set.
    """
    if isinstance(seed, Mapping):
        try:
            seed_cfg = validate_seed(seed)
        except SeedError as exc:
            raise GenesisError(f"invalid seed: {exc}") from exc
    elif isinstance(seed, SeedConfig):
        seed_cfg = seed
    else:
        raise GenesisError("seed must be a SeedConfig or mapping")

    if isinstance(peers, Mapping):
        try:
            peers_cfg = validate_peers(peers)
        except SeedError as exc:
            raise GenesisError(f"invalid peers: {exc}") from exc
    elif isinstance(peers, PeerDirectory):
        peers_cfg = peers
    else:
        raise GenesisError("peers must be a PeerDirectory or mapping")

    try:
        profile = SigningProfile.parse(signing_profile)
    except QuorumError as exc:
        raise GenesisError(str(exc)) from exc

    if type(demo_hooks) is not bool:
        raise GenesisError("demo_hooks must be a boolean")
    if type(allow_unsigned_acceptances) is not bool:
        raise GenesisError("allow_unsigned_acceptances must be a boolean")

    # 1. Validators (sorted deterministically by validator_id).
    sorted_val_ids = sorted(seed_cfg.validators.ids)
    val_key_records: list[dict[str, Any]] = []
    val_members_raw: list[dict[str, Any]] = []
    for vid in sorted_val_ids:
        vrec = public_bundle.validators.get(vid)
        if vrec is None:
            raise GenesisError(f"missing validator public record for {vid!r}")
        if vrec.key.suite_id != profile.suite_id:
            raise GenesisError(
                f"validator {vid!r} suite {vrec.key.suite_id!r} does not match profile "
                f"{profile.value!r} ({profile.suite_id!r})"
            )
        if vid not in peers_cfg.validators:
            raise GenesisError(f"missing peer endpoint for validator {vid!r}")
        val_key_records.append(dict(vrec.key.key))
        val_members_raw.append(
            {
                "validator_id": vid,
                "key_id": vrec.key.key_id,
                "key": dict(vrec.key.key),
            }
        )

    vset = build_validator_set(val_key_records, threshold=seed_cfg.validators.threshold)
    vset_digest = validator_set_digest(vset)

    # 2. Ledger parameters and deterministic height-zero domain anchors.
    init_epoch_str = format_index(seed_cfg.ledger.initial_epoch)
    init_policy_epoch_str = format_index(seed_cfg.ledger.initial_policy_epoch)
    exec_domain_digest = _derive_execution_domain_digest(
        protocol_id=seed_cfg.protocol_id,
        log_namespace=seed_cfg.ledger.log_namespace,
        branch_id=seed_cfg.ledger.branch_id,
        asset_id=seed_cfg.ledger.asset_id,
        exponent=seed_cfg.ledger.exponent,
        vset_digest=vset_digest,
    )
    genesis_cp_digest = _derive_genesis_checkpoint_digest(
        issuer=seed_cfg.ledger.issuer,
        log_namespace=seed_cfg.ledger.log_namespace,
        branch_id=seed_cfg.ledger.branch_id,
        initial_epoch=init_epoch_str,
        execution_domain_digest=exec_domain_digest,
        vset_digest=vset_digest,
    )

    # 3. Runtimes (active and standby) and owner bindings.
    owner_by_runtime: dict[str, str] = {
        acct.runtime_id: acct.account_id
        for acct in seed_cfg.accounts
        if acct.role == "owner" and acct.runtime_id is not None
    }
    runtimes_raw: dict[str, dict[str, Any]] = {}
    runtime_by_id = seed_cfg.runtime_map()
    for rt_id in sorted(runtime_by_id):
        rt = runtime_by_id[rt_id]
        srec = public_bundle.signers.get(rt.signer_id)
        if srec is None:
            raise GenesisError(f"missing signer public record for {rt.signer_id!r}")
        if rt.node_id not in peers_cfg.nodes:
            raise GenesisError(f"missing peer endpoint for node {rt.node_id!r}")
        runtimes_raw[rt_id] = {
            "runtime_id": rt.runtime_id,
            "node_id": rt.node_id,
            "signer_id": rt.signer_id,
            "label": rt.label,
            "owner_account_id": owner_by_runtime.get(rt.runtime_id),
            "delegate_key": _public_key_entry_dict(srec.delegate),
            "adjudicator_key": _public_key_entry_dict(srec.adjudicator),
            "kem_key": _public_key_entry_dict(srec.kem),
        }

    # 4. Optional extra delegates (e.g., auxiliary actor keys enrolled at seed).
    extra_delegates_by_owner: dict[str, list[tuple[str, PublicKeyRecord]]] = {}
    redteam_enrolled = False
    for extra in seed_cfg.extra_delegates:
        actor = public_bundle.actors.get(extra.holder_id)
        if actor is None or extra.key_name not in actor.keys:
            if extra.optional:
                continue
            raise GenesisError(
                f"missing required extra delegate {extra.holder_id!r}:{extra.key_name!r}"
            )
        krec = actor.keys[extra.key_name]
        if krec.suite_id != SUITE_SLH_DSA_128F:
            raise GenesisError(
                f"extra delegate {extra.holder_id!r}:{extra.key_name!r} must use "
                f"{SUITE_SLH_DSA_128F!r}, got {krec.suite_id!r}"
            )
        extra_delegates_by_owner.setdefault(extra.owner_account_id, []).append(
            (extra.key_name, krec)
        )
        redteam_enrolled = True

    # 5. Accounts (owners, payees, system accounts).
    seeded_procs_by_pub: dict[str, list[Any]] = {}
    for sproc in seed_cfg.seeded_procedures:
        seeded_procs_by_pub.setdefault(sproc.publisher_account_id, []).append(sproc)

    accounts_raw: dict[str, dict[str, Any]] = {}
    cold_owners = public_bundle.cold_device.owners
    for acct in sorted(seed_cfg.accounts, key=lambda a: a.account_id):
        if acct.role == "system":
            accounts_raw[acct.account_id] = {
                "account_id": acct.account_id,
                "label": acct.label,
                "role": "system",
                "exempt": True,
                "policy_epoch": None,
                "runtime_id": None,
                "node_id": None,
                "cold_root_key": None,
                "delegate_keys": [],
                "delegate_labels": {},
                "adjudicator_keys": [],
                "kem_key": None,
                "keyset": None,
                "keyset_commitment": None,
                "active_policy_root": None,
                "policy_state": None,
                "seeded_procedures": [],
            }
            continue

        cold_key = cold_owners.get(acct.account_id)
        if cold_key is None:
            raise GenesisError(
                f"missing cold-root public key for {acct.role} account {acct.account_id!r}"
            )

        delegate_entries: list[dict[str, Any]] = []
        adjudicator_entries: list[dict[str, Any]] = []
        kem_entry: dict[str, Any] | None = None
        node_id: str | None = None

        if acct.runtime_id is not None:
            rt = runtime_by_id[acct.runtime_id]
            srec = public_bundle.signers[rt.signer_id]
            node_id = rt.node_id
            delegate_entries.append(
                _public_key_entry_dict(srec.delegate, source="runtime", label=rt.runtime_id)
            )
            adjudicator_entries.append(
                _public_key_entry_dict(srec.adjudicator, source="runtime", label=rt.runtime_id)
            )
            kem_entry = _public_key_entry_dict(srec.kem, source="runtime", label=rt.runtime_id)

        for extra_name, extra_key in sorted(
            extra_delegates_by_owner.get(acct.account_id, []), key=lambda item: item[0]
        ):
            delegate_entries.append(
                _public_key_entry_dict(extra_key, source="extra_delegate", label=extra_name)
            )

        delegate_labels = _build_delegate_labels_from_entries(
            runtime_id=acct.runtime_id,
            node_id=node_id,
            delegate_entries=delegate_entries,
            path=f"genesis.accounts.{acct.account_id}",
        )

        keyset = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": acct.account_id,
                "policy_epoch": init_policy_epoch_str,
                "delegate_key_ids": [entry["key_id"] for entry in delegate_entries],
                "adjudicator_key_ids": [entry["key_id"] for entry in adjudicator_entries],
                "kem_key_id": None if kem_entry is None else kem_entry["key_id"],
                "cold_root_key_id": cold_key.key_id,
            },
        )
        kset_commit = digest_text(record_digest("keyset", keyset))
        active_root = _derive_policy_root(
            account_id=acct.account_id,
            policy_epoch=init_policy_epoch_str,
            keyset_commit=kset_commit,
            cold_root_key_id=cold_key.key_id,
            execution_domain_digest=exec_domain_digest,
        )
        policy_state = validate(
            "account.policy_state",
            {
                "schema": "wwaa-poc/account.policy_state/1",
                "account_id": acct.account_id,
                "policy_epoch": init_policy_epoch_str,
                "keyset_commitment": kset_commit,
                "active_policy_root": active_root,
                "predecessor_update_digest": None,
                "checkpoint_digest": genesis_cp_digest,
            },
        )
        acct_seeded_procs: list[dict[str, Any]] = [
            _build_seeded_procedure_entry(
                procedure_id=sproc.procedure_id,
                revision=sproc.revision,
                publisher_account_id=acct.account_id,
                compartment=sproc.compartment,
                purpose=sproc.purpose,
                bom_id=sproc.bom_id,
                bom_revision=sproc.bom_revision,
                contributors=[
                    {"contributor_id": c.contributor_id, "weight": c.weight}
                    for c in sproc.contributors
                ],
                content=sproc.payload,
                observer_policy_digest=active_root,
                initial_epoch_str=init_epoch_str,
            )
            for sproc in sorted(
                seeded_procs_by_pub.get(acct.account_id, []),
                key=lambda item: (item.procedure_id, item.revision_num),
            )
        ]
        accounts_raw[acct.account_id] = {
            "account_id": acct.account_id,
            "label": acct.label,
            "role": acct.role,
            "exempt": False,
            "policy_epoch": init_policy_epoch_str,
            "runtime_id": acct.runtime_id,
            "node_id": node_id,
            "cold_root_key": _public_key_entry_dict(cold_key),
            "delegate_keys": delegate_entries,
            "delegate_labels": delegate_labels,
            "adjudicator_keys": adjudicator_entries,
            "kem_key": kem_entry,
            "keyset": keyset,
            "keyset_commitment": kset_commit,
            "active_policy_root": active_root,
            "policy_state": policy_state,
            "seeded_procedures": acct_seeded_procs,
        }

    # 6. Initial height-zero ledger operations (ISSUE_FIXTURE then BOND_POST).
    initial_ops_raw: list[dict[str, Any]] = []
    initial_bond_terms_raw: dict[str, dict[str, Any]] = {}

    for acct in sorted(seed_cfg.accounts, key=lambda a: a.account_id):
        if acct.opening_balance_micro <= 0:
            continue
        op = LedgerOp.ISSUE_FIXTURE
        ptype = PAYLOAD_TYPE[op]
        payload = validate(
            ptype,
            {
                "schema": f"wwaa-poc/{ptype}/1",
                "asset_id": seed_cfg.ledger.asset_id,
                "exponent": seed_cfg.ledger.exponent,
                "beneficiary_account": account_ref("spendable", acct.account_id),
                "amount": acct.opening_balance,
            },
        )
        initial_ops_raw.append(
            {
                "idem_key": f"genesis-issue-{acct.account_id}",
                "principal_id": "issuer",
                "op": op.value,
                "payload_type": ptype,
                "payload": payload,
                "payload_digest": digest_text(record_digest(ptype, payload)),
            }
        )

    for bond in sorted(seed_cfg.bonds, key=lambda b: b.bond_id):
        validated_terms = validate("bond.terms", dict(bond.terms))
        terms_digest = digest_text(record_digest("bond.terms", validated_terms))
        initial_bond_terms_raw[terms_digest] = validated_terms
        op = LedgerOp.BOND_POST
        ptype = PAYLOAD_TYPE[op]
        payload = validate(
            ptype,
            {
                "schema": f"wwaa-poc/{ptype}/1",
                "asset_id": seed_cfg.ledger.asset_id,
                "exponent": seed_cfg.ledger.exponent,
                "bond_terms_digest": terms_digest,
                "payer_account": account_ref("spendable", bond.account_id),
                "bond_account": account_ref("bond_free", bond.bond_id),
                "amount": bond.amount,
            },
        )
        initial_ops_raw.append(
            {
                "idem_key": f"genesis-bond-{bond.bond_id}",
                "principal_id": bond.account_id,
                "op": op.value,
                "payload_type": ptype,
                "payload": payload,
                "payload_digest": digest_text(record_digest(ptype, payload)),
            }
        )

    # 7. Initial royalty-policy acceptances signed by each accepting payee's cold root.
    acc_domain_digest = genesis_acceptance_domain_digest(
        protocol_id=seed_cfg.protocol_id,
        log_namespace=seed_cfg.ledger.log_namespace,
        branch_id=seed_cfg.ledger.branch_id,
        asset_id=seed_cfg.ledger.asset_id,
        exponent=seed_cfg.ledger.exponent,
    )
    cold_acceptances = public_bundle.cold_device.acceptances
    initial_acceptances_raw: list[dict[str, Any]] = []
    any_unsigned_acceptance = False
    for acc in sorted(seed_cfg.royalty_acceptances, key=lambda a: a.acceptance_id):
        policy_ref = {
            "policy_id": acc.policy_id,
            "publisher_account_id": acc.publisher_account_id,
            "fee_amount": acc.fee_amount,
            "granted_actions": list(acc.granted_actions),
            "denied_rights": list(acc.denied_rights),
            "fee_split": [
                {"payee_account_id": row.payee_account_id, "basis_points": row.basis_points}
                for row in acc.fee_split
            ],
            "pool_account_id": acc.pool_account_id,
            "pool_split": [
                {"payee_account_id": row.payee_account_id, "basis_points": row.basis_points}
                for row in acc.pool_split
            ],
            "cascade": acc.cascade,
        }
        for accepting_acct in sorted(acc.accepting_accounts):
            acct_entry = accounts_raw[accepting_acct]
            cold_key_rec = cold_owners[accepting_acct]
            cold_kid = acct_entry["cold_root_key"]["key_id"]
            acc_item_id = f"{acc.acceptance_id}:{accepting_acct}"
            acc_digest = _derive_acceptance_digest(
                acceptance_id=acc_item_id,
                account_id=accepting_acct,
                cold_root_key_id=cold_kid,
                role=acct_entry["role"],
                royalty_policy_ref=policy_ref,
            )
            cold_sig_entry = cold_acceptances.get(acc_item_id)
            sig_dict: dict[str, Any] | None = None
            if cold_sig_entry is not None:
                if (
                    cold_sig_entry.account_id != accepting_acct
                    or cold_sig_entry.acceptance_digest != acc_digest
                ):
                    raise GenesisError(
                        f"genesis.initial_acceptances.{acc_item_id}: cold acceptance record does not match seed"
                    )
                sig_dict = _verify_acceptance_signature(
                    cold_sig_entry.signature,
                    path=f"genesis.initial_acceptances.{acc_item_id}",
                    acceptance_id=acc_item_id,
                    account_id=accepting_acct,
                    publisher_account_id=acc.publisher_account_id,
                    cold_key=cold_key_rec,
                    policy_epoch=init_policy_epoch_str,
                    keyset_commitment=acct_entry["keyset_commitment"],
                    acceptance_digest=acc_digest,
                    expected_domain_digest=acc_domain_digest,
                )
            else:
                if not allow_unsigned_acceptances:
                    raise GenesisError(
                        f"genesis.initial_acceptances.{acc_item_id}: missing cold-root signature for "
                        f"account {accepting_acct!r} (refusing unsigned acceptance by default)"
                    )
                any_unsigned_acceptance = True
            initial_acceptances_raw.append(
                {
                    "acceptance_id": acc_item_id,
                    "account_id": accepting_acct,
                    "cold_root_key_id": cold_kid,
                    "role": acct_entry["role"],
                    "royalty_policy_ref": policy_ref,
                    "acceptance_digest": acc_digest,
                    "signature": sig_dict,
                }
            )

    raw_doc: dict[str, Any] = {
        "schema": GENESIS_SCHEMA,
        "version": GENESIS_VERSION,
        "protocol_id": seed_cfg.protocol_id,
        "demo_only": seed_cfg.demo_only,
        "ledger": {
            "asset_id": seed_cfg.ledger.asset_id,
            "exponent": seed_cfg.ledger.exponent,
            "alpha_q": format_index(ALPHA_Q),
            "initial_index_q": format_index(Q64_ONE),
            "hold_rules_version": HOLD_RULES_VERSION,
            "epoch_seconds": EPOCH_SECONDS,
            "initial_epoch": init_epoch_str,
            "initial_policy_epoch": init_policy_epoch_str,
            "log_namespace": seed_cfg.ledger.log_namespace,
            "branch_id": seed_cfg.ledger.branch_id,
            "issuer": seed_cfg.ledger.issuer,
            "execution_domain_digest": exec_domain_digest,
            "genesis_checkpoint_digest": genesis_cp_digest,
        },
        "validators": {
            "threshold": seed_cfg.validators.threshold,
            "signing_profile": profile.value,
            "validator_set": vset,
            "validator_set_digest": vset_digest,
            "members": val_members_raw,
        },
        "runtimes": runtimes_raw,
        "accounts": accounts_raw,
        "peers": peers_cfg.to_dict(),
        "initial_bond_terms": initial_bond_terms_raw,
        "initial_ledger_ops": initial_ops_raw,
        "initial_acceptances": initial_acceptances_raw,
        "demo_flags": {
            "hooks_enabled": demo_hooks,
            "redteam_enabled": redteam_enrolled,
            "signing_profile": profile.value,
            "unsigned_acceptances_allowed": any_unsigned_acceptance,
        },
    }
    return validate_genesis(raw_doc, allow_unsigned_acceptances=allow_unsigned_acceptances)


def validate_genesis(
    raw: Mapping[str, Any] | bytes,
    *,
    allow_unsigned_acceptances: bool = False,
) -> Genesis:
    """Strictly validate a genesis document (canonical JSON bytes or mapping) and return ``Genesis``."""
    if type(allow_unsigned_acceptances) is not bool:
        raise GenesisError("allow_unsigned_acceptances must be a boolean")
    if isinstance(raw, bytes):
        try:
            parsed = loads_strict(raw, reject_noncanonical=True, max_bytes=_MAX_GENESIS_BYTES)
        except CanonicalError as exc:
            raise GenesisError(f"genesis JSON invalid or non-canonical: {exc}") from exc
    elif isinstance(raw, Mapping):
        try:
            canon_check = dumps(dict(raw))
            parsed = loads_strict(canon_check, reject_noncanonical=True, max_bytes=_MAX_GENESIS_BYTES)
        except CanonicalError as exc:
            raise GenesisError(f"genesis object is not canonicalizable: {exc}") from exc
    else:
        raise GenesisError("genesis input must be canonical JSON bytes or a mapping")

    try:
        _scan_for_secret_indicators(parsed, Path("genesis.json"))
    except PublicRecordError as exc:
        raise GenesisError(str(exc)) from exc

    top = _require_exact_keys(
        parsed,
        frozenset(
            {
                "schema",
                "version",
                "protocol_id",
                "demo_only",
                "ledger",
                "validators",
                "runtimes",
                "accounts",
                "peers",
                "initial_bond_terms",
                "initial_ledger_ops",
                "initial_acceptances",
                "demo_flags",
            }
        ),
        "genesis",
    )
    if top["schema"] != GENESIS_SCHEMA:
        raise GenesisError(f"genesis.schema: expected {GENESIS_SCHEMA!r}, got {top['schema']!r}")
    version = _require_int(top["version"], "genesis.version", minimum=1, maximum=1)
    if version != GENESIS_VERSION:
        raise GenesisError(f"genesis.version: expected {GENESIS_VERSION}, got {version}")
    check_hold_rules(top)
    if top["protocol_id"] != "wwaa-poc":
        raise GenesisError(f"genesis.protocol_id: expected 'wwaa-poc', got {top['protocol_id']!r}")
    demo_only = _require_bool(top["demo_only"], "genesis.demo_only")

    # 1. Validators
    raw_vals = _require_exact_keys(
        top["validators"],
        frozenset({"threshold", "signing_profile", "validator_set", "validator_set_digest", "members"}),
        "genesis.validators",
    )
    try:
        profile = SigningProfile.parse(raw_vals["signing_profile"])
    except QuorumError as exc:
        raise GenesisError(f"genesis.validators.signing_profile: {exc}") from exc

    raw_members = raw_vals["members"]
    if not isinstance(raw_members, list) or not raw_members:
        raise GenesisError("genesis.validators.members: expected a non-empty list")
    members: list[ValidatorMember] = []
    seen_vids: set[str] = set()
    seen_vkids: set[str] = set()
    member_key_records: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_members):
        m_path = f"genesis.validators.members[{idx}]"
        m_obj = _require_exact_keys(item, frozenset({"validator_id", "key_id", "key"}), m_path)
        vid = _require_ident(m_obj["validator_id"], f"{m_path}.validator_id")
        if vid in seen_vids:
            raise GenesisError(f"{m_path}.validator_id: duplicate validator {vid!r}")
        seen_vids.add(vid)
        k_entry = _validate_embedded_key_entry(
            {"key_id": m_obj["key_id"], "key": m_obj["key"]},
            path=m_path,
            allowed_suites=frozenset({profile.suite_id}),
        )
        if k_entry.key_id in seen_vkids:
            raise GenesisError(f"{m_path}.key_id: duplicate validator key_id")
        seen_vkids.add(k_entry.key_id)
        member_key_records.append(dict(k_entry.key_record))
        members.append(ValidatorMember(validator_id=vid, key_id=k_entry.key_id, key=k_entry))

    if [m.validator_id for m in members] != sorted(m.validator_id for m in members):
        raise GenesisError("genesis.validators.members: must be sorted by validator_id")

    threshold = _require_int(
        raw_vals["threshold"], "genesis.validators.threshold", minimum=1, maximum=len(members)
    )
    expected_vset = build_validator_set(member_key_records, threshold=threshold)
    try:
        actual_vset = validate("validator_set", dict(raw_vals["validator_set"]))
    except (SchemaError, TypeError, ValueError) as exc:
        raise GenesisError(f"genesis.validators.validator_set: {exc}") from exc
    if actual_vset != expected_vset:
        raise GenesisError("genesis.validators.validator_set does not match enrolled members/threshold")
    expected_vset_digest = validator_set_digest(actual_vset)
    if raw_vals["validator_set_digest"] != expected_vset_digest:
        raise GenesisError("genesis.validators.validator_set_digest mismatch")

    validators_cfg = ValidatorConfig(
        threshold=threshold,
        signing_profile=profile,
        _validator_set=_freeze(actual_vset),
        validator_set_digest=expected_vset_digest,
        members=tuple(members),
    )

    # 2. Ledger
    raw_ledger = _require_exact_keys(
        top["ledger"],
        frozenset(
            {
                "asset_id",
                "exponent",
                "alpha_q",
                "initial_index_q",
                "hold_rules_version",
                "epoch_seconds",
                "initial_epoch",
                "initial_policy_epoch",
                "log_namespace",
                "branch_id",
                "issuer",
                "execution_domain_digest",
                "genesis_checkpoint_digest",
            }
        ),
        "genesis.ledger",
    )
    if raw_ledger["asset_id"] != FIXTURE_ASSET_ID:
        raise GenesisError(f"genesis.ledger.asset_id: expected {FIXTURE_ASSET_ID!r}")
    exponent = _require_int(raw_ledger["exponent"], "genesis.ledger.exponent", minimum=0, maximum=18)
    if exponent != FIXTURE_ASSET_EXPONENT:
        raise GenesisError(f"genesis.ledger.exponent: expected {FIXTURE_ASSET_EXPONENT}")
    if raw_ledger["alpha_q"] != format_index(ALPHA_Q):
        raise GenesisError("genesis.ledger.alpha_q does not match frozen ALPHA_Q")
    if raw_ledger["initial_index_q"] != format_index(Q64_ONE):
        raise GenesisError("genesis.ledger.initial_index_q does not match 2**64")
    epoch_seconds = _require_int(
        raw_ledger["epoch_seconds"], "genesis.ledger.epoch_seconds", minimum=1, maximum=86400
    )
    if epoch_seconds != EPOCH_SECONDS:
        raise GenesisError(f"genesis.ledger.epoch_seconds: expected {EPOCH_SECONDS}")
    try:
        init_epoch = parse_index(raw_ledger["initial_epoch"])
        init_policy_epoch = parse_index(raw_ledger["initial_policy_epoch"])
    except (CanonicalError, TypeError) as exc:
        raise GenesisError(f"genesis.ledger epoch index invalid: {exc}") from exc
    if init_policy_epoch < 1:
        raise GenesisError("genesis.ledger.initial_policy_epoch must be >= 1")
    log_ns = _require_ident(raw_ledger["log_namespace"], "genesis.ledger.log_namespace")
    branch_id = _require_ident(raw_ledger["branch_id"], "genesis.ledger.branch_id")
    issuer = _require_ident(raw_ledger["issuer"], "genesis.ledger.issuer")
    expected_exec_domain = _derive_execution_domain_digest(
        protocol_id="wwaa-poc",
        log_namespace=log_ns,
        branch_id=branch_id,
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        vset_digest=expected_vset_digest,
    )
    if raw_ledger["execution_domain_digest"] != expected_exec_domain:
        raise GenesisError("genesis.ledger.execution_domain_digest mismatch")
    expected_cp_digest = _derive_genesis_checkpoint_digest(
        issuer=issuer,
        log_namespace=log_ns,
        branch_id=branch_id,
        initial_epoch=raw_ledger["initial_epoch"],
        execution_domain_digest=expected_exec_domain,
        vset_digest=expected_vset_digest,
    )
    if raw_ledger["genesis_checkpoint_digest"] != expected_cp_digest:
        raise GenesisError("genesis.ledger.genesis_checkpoint_digest mismatch")

    ledger_cfg = LedgerConfig(
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        alpha_q=ALPHA_Q,
        initial_index_q=Q64_ONE,
        hold_rules_version=HOLD_RULES_VERSION,
        epoch_seconds=EPOCH_SECONDS,
        initial_epoch=init_epoch,
        initial_policy_epoch=init_policy_epoch,
        log_namespace=log_ns,
        branch_id=branch_id,
        issuer=issuer,
        execution_domain_digest=expected_exec_domain,
        genesis_checkpoint_digest=expected_cp_digest,
    )

    # 3. Peers
    raw_peers = _require_exact_keys(
        top["peers"], frozenset({"nodes", "sequencer", "validators"}), "genesis.peers"
    )
    peers_cfg = _validate_genesis_peers(raw_peers)

    # 4. Runtimes
    raw_runtimes = top["runtimes"]
    if not isinstance(raw_runtimes, Mapping) or not raw_runtimes:
        raise GenesisError("genesis.runtimes: expected non-empty mapping")
    runtimes: dict[str, RuntimeEntry] = {}
    seen_nodes: set[str] = set()
    seen_signers: set[str] = set()
    for rt_id in sorted(raw_runtimes):
        r_path = f"genesis.runtimes.{rt_id}"
        rt_obj = _require_exact_keys(
            raw_runtimes[rt_id],
            frozenset(
                {
                    "runtime_id",
                    "node_id",
                    "signer_id",
                    "label",
                    "owner_account_id",
                    "delegate_key",
                    "adjudicator_key",
                    "kem_key",
                }
            ),
            r_path,
        )
        if rt_obj["runtime_id"] != rt_id:
            raise GenesisError(f"{r_path}.runtime_id must match map key {rt_id!r}")
        _require_ident(rt_id, f"{r_path}.runtime_id")
        node_id = _require_ident(rt_obj["node_id"], f"{r_path}.node_id")
        signer_id = _require_ident(rt_obj["signer_id"], f"{r_path}.signer_id")
        if node_id in seen_nodes:
            raise GenesisError(f"{r_path}.node_id: duplicate node_id {node_id!r}")
        if signer_id in seen_signers:
            raise GenesisError(f"{r_path}.signer_id: duplicate signer_id {signer_id!r}")
        seen_nodes.add(node_id)
        seen_signers.add(signer_id)
        if node_id not in peers_cfg.nodes:
            raise GenesisError(f"{r_path}.node_id: {node_id!r} missing from genesis.peers.nodes")
        rt_label = rt_obj["label"]
        if not isinstance(rt_label, str) or not rt_label.strip():
            raise GenesisError(f"{r_path}.label: expected non-empty string")
        owner_acct = rt_obj["owner_account_id"]
        if owner_acct is not None:
            owner_acct = _require_ident(owner_acct, f"{r_path}.owner_account_id")
        del_key = _validate_embedded_key_entry(
            rt_obj["delegate_key"],
            path=f"{r_path}.delegate_key",
            allowed_suites=frozenset({SUITE_SLH_DSA_128F}),
        )
        adj_key = _validate_embedded_key_entry(
            rt_obj["adjudicator_key"],
            path=f"{r_path}.adjudicator_key",
            allowed_suites=frozenset({SUITE_SLH_DSA_128F}),
        )
        kem_key = _validate_embedded_key_entry(
            rt_obj["kem_key"],
            path=f"{r_path}.kem_key",
            allowed_suites=frozenset({SUITE_FRODOKEM_640_SHAKE}),
        )
        runtimes[rt_id] = RuntimeEntry(
            runtime_id=rt_id,
            node_id=node_id,
            signer_id=signer_id,
            label=rt_label,
            owner_account_id=owner_acct,
            delegate_key=del_key,
            adjudicator_key=adj_key,
            kem_key=kem_key,
        )

    for member in validators_cfg.members:
        if member.validator_id not in peers_cfg.validators:
            raise GenesisError(
                f"genesis.peers.validators: missing endpoint for {member.validator_id!r}"
            )

    # 5. Accounts
    raw_accounts = top["accounts"]
    if not isinstance(raw_accounts, Mapping) or not raw_accounts:
        raise GenesisError("genesis.accounts: expected non-empty mapping")
    accounts: dict[str, AccountEntry] = {}
    enrolled_key_owners: dict[str, str] = {
        member.key_id: f"validator:{member.validator_id}" for member in validators_cfg.members
    }
    runtime_key_owners: dict[str, str] = {}
    for rt in runtimes.values():
        for role_name, kentry in (
            ("delegate", rt.delegate_key),
            ("adjudicator", rt.adjudicator_key),
            ("kem", rt.kem_key),
        ):
            if kentry.key_id in enrolled_key_owners:
                raise GenesisError(
                    f"genesis.runtimes.{rt.runtime_id}.{role_name}_key: key_id {kentry.key_id} "
                    f"already enrolled under {enrolled_key_owners[kentry.key_id]}"
                )
            prev_rt = runtime_key_owners.get(kentry.key_id)
            if prev_rt is not None:
                raise GenesisError(
                    f"genesis.runtimes.{rt.runtime_id}.{role_name}_key: key_id {kentry.key_id} "
                    f"already enrolled under {prev_rt}"
                )
            runtime_key_owners[kentry.key_id] = f"runtime:{rt.runtime_id}:{role_name}"
            if rt.owner_account_id is None:
                # Standby runtime keys cannot appear under any account.
                enrolled_key_owners[kentry.key_id] = f"standby_runtime:{rt.runtime_id}:{role_name}"

    def _claim_account_key(kid: str, desc: str, path: str) -> None:
        prev = enrolled_key_owners.get(kid)
        if prev is not None:
            raise GenesisError(
                f"{path}: key_id {kid} already enrolled under {prev} (cannot also enroll under {desc})"
            )
        enrolled_key_owners[kid] = desc

    for acct_id in sorted(raw_accounts):
        a_path = f"genesis.accounts.{acct_id}"
        a_obj = _require_exact_keys(
            raw_accounts[acct_id],
            frozenset(
                {
                    "account_id",
                    "label",
                    "role",
                    "exempt",
                    "policy_epoch",
                    "runtime_id",
                    "node_id",
                    "cold_root_key",
                    "delegate_keys",
                    "delegate_labels",
                    "adjudicator_keys",
                    "kem_key",
                    "keyset",
                    "keyset_commitment",
                    "active_policy_root",
                    "policy_state",
                    "seeded_procedures",
                }
            ),
            a_path,
        )
        if a_obj["account_id"] != acct_id:
            raise GenesisError(f"{a_path}.account_id must match map key {acct_id!r}")
        _require_ident(acct_id, f"{a_path}.account_id")
        a_label = a_obj["label"]
        if not isinstance(a_label, str) or not a_label.strip():
            raise GenesisError(f"{a_path}.label: expected non-empty string")
        role = a_obj["role"]
        if not isinstance(role, str) or role not in _VALID_ROLES:
            raise GenesisError(f"{a_path}.role: invalid role {role!r}")
        exempt = _require_bool(a_obj["exempt"], f"{a_path}.exempt")

        if role == "system":
            if not exempt or acct_id not in EXEMPT_ACCOUNTS:
                raise GenesisError(f"{a_path}: system account must be exempt and in {EXEMPT_ACCOUNTS}")
            for null_field in (
                "policy_epoch",
                "runtime_id",
                "node_id",
                "cold_root_key",
                "kem_key",
                "keyset",
                "keyset_commitment",
                "active_policy_root",
                "policy_state",
            ):
                if a_obj[null_field] is not None:
                    raise GenesisError(f"{a_path}.{null_field}: system account field must be null")
            if (
                a_obj["delegate_keys"] != []
                or a_obj["adjudicator_keys"] != []
                or a_obj["delegate_labels"] != {}
                or a_obj["seeded_procedures"] != []
            ):
                raise GenesisError(
                    f"{a_path}: system account cannot have delegate/adjudicator keys, labels, or seeded procedures"
                )
            accounts[acct_id] = AccountEntry(
                account_id=acct_id,
                label=a_label,
                role="system",
                exempt=True,
                policy_epoch=None,
                runtime_id=None,
                node_id=None,
                cold_root_key=None,
                delegate_keys=(),
                adjudicator_keys=(),
                kem_key=None,
                _keyset=None,
                keyset_commitment=None,
                active_policy_root=None,
                _policy_state=None,
                delegate_labels=MappingProxyType({}),
                seeded_procedures=(),
            )
            continue

        if exempt:
            raise GenesisError(f"{a_path}.exempt: {role} account cannot be exempt")
        if a_obj["policy_epoch"] != raw_ledger["initial_policy_epoch"]:
            raise GenesisError(f"{a_path}.policy_epoch must equal ledger.initial_policy_epoch")

        cold_key = _validate_embedded_key_entry(
            a_obj["cold_root_key"],
            path=f"{a_path}.cold_root_key",
            allowed_suites=frozenset({SUITE_SLH_DSA_128S}),
        )
        _claim_account_key(cold_key.key_id, f"account:{acct_id}:cold_root", f"{a_path}.cold_root_key")

        if not isinstance(a_obj["delegate_keys"], list):
            raise GenesisError(f"{a_path}.delegate_keys: expected list")
        if not isinstance(a_obj["adjudicator_keys"], list):
            raise GenesisError(f"{a_path}.adjudicator_keys: expected list")

        del_keys = tuple(
            _validate_embedded_key_entry(
                item,
                path=f"{a_path}.delegate_keys[{i}]",
                allowed_suites=frozenset({SUITE_SLH_DSA_128F}),
                extra_fields=frozenset({"source", "label"}),
            )
            for i, item in enumerate(a_obj["delegate_keys"])
        )
        for i, dk in enumerate(del_keys):
            _claim_account_key(
                dk.key_id, f"account:{acct_id}:delegate[{i}]", f"{a_path}.delegate_keys[{i}]"
            )
        adj_keys = tuple(
            _validate_embedded_key_entry(
                item,
                path=f"{a_path}.adjudicator_keys[{i}]",
                allowed_suites=frozenset({SUITE_SLH_DSA_128F}),
                extra_fields=frozenset({"source", "label"}),
            )
            for i, item in enumerate(a_obj["adjudicator_keys"])
        )
        for i, ak in enumerate(adj_keys):
            _claim_account_key(
                ak.key_id, f"account:{acct_id}:adjudicator[{i}]", f"{a_path}.adjudicator_keys[{i}]"
            )
        kem_entry: KeyEntry | None = None
        if a_obj["kem_key"] is not None:
            kem_entry = _validate_embedded_key_entry(
                a_obj["kem_key"],
                path=f"{a_path}.kem_key",
                allowed_suites=frozenset({SUITE_FRODOKEM_640_SHAKE}),
                extra_fields=frozenset({"source", "label"}),
            )
            _claim_account_key(kem_entry.key_id, f"account:{acct_id}:kem", f"{a_path}.kem_key")

        rt_id_ref = a_obj["runtime_id"]
        node_id_ref = a_obj["node_id"]
        if role == "payee":
            if rt_id_ref is not None or node_id_ref is not None:
                raise GenesisError(f"{a_path}: payee account cannot bind a runtime or node")
            if del_keys or adj_keys or kem_entry is not None:
                raise GenesisError(f"{a_path}: payee account cannot carry runtime hot keys")
        elif rt_id_ref is not None:
            if rt_id_ref not in runtimes:
                raise GenesisError(f"{a_path}.runtime_id: unknown runtime {rt_id_ref!r}")
            rt = runtimes[rt_id_ref]
            if node_id_ref != rt.node_id or rt.owner_account_id != acct_id:
                raise GenesisError(f"{a_path}: runtime/node binding mismatch for {rt_id_ref!r}")
            if not del_keys or del_keys[0].key_id != rt.delegate_key.key_id:
                raise GenesisError(f"{a_path}: primary delegate key does not match runtime {rt_id_ref!r}")
            if not adj_keys or adj_keys[0].key_id != rt.adjudicator_key.key_id:
                raise GenesisError(f"{a_path}: adjudicator key does not match runtime {rt_id_ref!r}")
            if kem_entry is None or kem_entry.key_id != rt.kem_key.key_id:
                raise GenesisError(f"{a_path}: kem key does not match runtime {rt_id_ref!r}")
        else:
            if node_id_ref is not None:
                raise GenesisError(f"{a_path}.node_id must be null when runtime_id is null")

        expected_del_labels = _build_delegate_labels_from_entries(
            runtime_id=rt_id_ref,
            node_id=node_id_ref,
            delegate_entries=del_keys,
            path=a_path,
        )
        raw_del_labels = a_obj["delegate_labels"]
        if not isinstance(raw_del_labels, Mapping) or dict(raw_del_labels) != expected_del_labels:
            raise GenesisError(f"{a_path}.delegate_labels does not match account delegate keys")

        try:
            validated_keyset = validate("keyset", dict(a_obj["keyset"]))
        except (SchemaError, TypeError, ValueError) as exc:
            raise GenesisError(f"{a_path}.keyset: {exc}") from exc
        if (
            validated_keyset["account_id"] != acct_id
            or validated_keyset["policy_epoch"] != a_obj["policy_epoch"]
            or validated_keyset["cold_root_key_id"] != cold_key.key_id
            or validated_keyset["delegate_key_ids"] != [k.key_id for k in del_keys]
            or validated_keyset["adjudicator_key_ids"] != [k.key_id for k in adj_keys]
            or validated_keyset["kem_key_id"] != (None if kem_entry is None else kem_entry.key_id)
        ):
            raise GenesisError(f"{a_path}.keyset does not match account keys")

        expected_kset_commit = digest_text(record_digest("keyset", validated_keyset))
        if a_obj["keyset_commitment"] != expected_kset_commit:
            raise GenesisError(f"{a_path}.keyset_commitment mismatch")

        expected_policy_root = _derive_policy_root(
            account_id=acct_id,
            policy_epoch=a_obj["policy_epoch"],
            keyset_commit=expected_kset_commit,
            cold_root_key_id=cold_key.key_id,
            execution_domain_digest=expected_exec_domain,
        )
        if a_obj["active_policy_root"] != expected_policy_root:
            raise GenesisError(f"{a_path}.active_policy_root mismatch")

        try:
            validated_pstate = validate("account.policy_state", dict(a_obj["policy_state"]))
        except (SchemaError, TypeError, ValueError) as exc:
            raise GenesisError(f"{a_path}.policy_state: {exc}") from exc
        if (
            validated_pstate["account_id"] != acct_id
            or validated_pstate["policy_epoch"] != a_obj["policy_epoch"]
            or validated_pstate["keyset_commitment"] != expected_kset_commit
            or validated_pstate["active_policy_root"] != expected_policy_root
            or validated_pstate["predecessor_update_digest"] is not None
            or validated_pstate["checkpoint_digest"] != expected_cp_digest
        ):
            raise GenesisError(f"{a_path}.policy_state does not match account policy anchors")

        raw_seeded_procs = a_obj["seeded_procedures"]
        if not isinstance(raw_seeded_procs, list):
            raise GenesisError(f"{a_path}.seeded_procedures: expected list")
        if role == "payee" and raw_seeded_procs:
            raise GenesisError(f"{a_path}.seeded_procedures: payee account cannot carry seeded procedures")
        seeded_procs: list[SeededProcedure] = []
        seen_proc_keys: set[tuple[str, int]] = set()
        for pidx, pitem in enumerate(raw_seeded_procs):
            sp = _validate_seeded_procedure_entry(
                pitem,
                path=f"{a_path}.seeded_procedures[{pidx}]",
                account_id=acct_id,
                expected_policy_root=expected_policy_root,
                initial_epoch_str=raw_ledger["initial_epoch"],
            )
            pkey = (sp.procedure_id, sp.revision)
            if pkey in seen_proc_keys:
                raise GenesisError(f"{a_path}.seeded_procedures[{pidx}]: duplicate procedure {pkey!r}")
            seen_proc_keys.add(pkey)
            seeded_procs.append(sp)
        if [(sp.procedure_id, sp.revision) for sp in seeded_procs] != sorted(
            (sp.procedure_id, sp.revision) for sp in seeded_procs
        ):
            raise GenesisError(
                f"{a_path}.seeded_procedures: must be sorted by (procedure_id, revision)"
            )

        accounts[acct_id] = AccountEntry(
            account_id=acct_id,
            label=a_label,
            role=role,
            exempt=False,
            policy_epoch=init_policy_epoch,
            runtime_id=rt_id_ref,
            node_id=node_id_ref,
            cold_root_key=cold_key,
            delegate_keys=del_keys,
            adjudicator_keys=adj_keys,
            kem_key=kem_entry,
            _keyset=_freeze(validated_keyset),
            keyset_commitment=expected_kset_commit,
            active_policy_root=expected_policy_root,
            _policy_state=_freeze(validated_pstate),
            delegate_labels=MappingProxyType(expected_del_labels),
            seeded_procedures=tuple(seeded_procs),
        )

    for rt in runtimes.values():
        if rt.owner_account_id is not None:
            owner_entry = accounts.get(rt.owner_account_id)
            if owner_entry is None or owner_entry.runtime_id != rt.runtime_id:
                raise GenesisError(
                    f"genesis.runtimes.{rt.runtime_id}: owner {rt.owner_account_id!r} binding mismatch"
                )
        else:
            for acct_entry in accounts.values():
                if acct_entry.runtime_id == rt.runtime_id or acct_entry.node_id == rt.node_id:
                    raise GenesisError(
                        f"genesis.runtimes.{rt.runtime_id}: standby runtime bound on account {acct_entry.account_id!r}"
                    )

    # 6. Initial bond terms
    raw_bond_terms = top["initial_bond_terms"]
    if not isinstance(raw_bond_terms, Mapping):
        raise GenesisError("genesis.initial_bond_terms: expected mapping")
    bond_terms_map: dict[str, Mapping[str, Any]] = {}
    for bdigest in sorted(raw_bond_terms):
        _require_digest(bdigest, f"genesis.initial_bond_terms.{bdigest}")
        try:
            validated_bt = validate("bond.terms", dict(raw_bond_terms[bdigest]))
        except (SchemaError, TypeError, ValueError) as exc:
            raise GenesisError(f"genesis.initial_bond_terms.{bdigest}: {exc}") from exc
        computed_bt = digest_text(record_digest("bond.terms", validated_bt))
        if computed_bt != bdigest:
            raise GenesisError(
                f"genesis.initial_bond_terms: key {bdigest} does not match record digest {computed_bt}"
            )
        bond_terms_map[bdigest] = _freeze(validated_bt)

    # 7. Initial height-zero ledger operations
    raw_ops = top["initial_ledger_ops"]
    if not isinstance(raw_ops, list):
        raise GenesisError("genesis.initial_ledger_ops: expected list")
    initial_ops: list[InitialLedgerOp] = []
    seen_idems: set[str] = set()
    for idx, item in enumerate(raw_ops):
        o_path = f"genesis.initial_ledger_ops[{idx}]"
        o_obj = _require_exact_keys(
            item,
            frozenset({"idem_key", "principal_id", "op", "payload_type", "payload", "payload_digest"}),
            o_path,
        )
        idem = _require_ident(o_obj["idem_key"], f"{o_path}.idem_key")
        if idem in seen_idems:
            raise GenesisError(f"{o_path}.idem_key: duplicate idem_key {idem!r}")
        seen_idems.add(idem)
        principal = _require_ident(o_obj["principal_id"], f"{o_path}.principal_id")
        try:
            op = LedgerOp(o_obj["op"])
        except ValueError as exc:
            raise GenesisError(f"{o_path}.op: unknown ledger op {o_obj['op']!r}") from exc
        expected_ptype = PAYLOAD_TYPE[op]
        if o_obj["payload_type"] != expected_ptype:
            raise GenesisError(f"{o_path}.payload_type: expected {expected_ptype!r}")
        try:
            validated_payload = validate(expected_ptype, dict(o_obj["payload"]))
        except (SchemaError, TypeError, ValueError) as exc:
            raise GenesisError(f"{o_path}.payload: {exc}") from exc
        computed_pdigest = digest_text(record_digest(expected_ptype, validated_payload))
        if o_obj["payload_digest"] != computed_pdigest:
            raise GenesisError(f"{o_path}.payload_digest mismatch")
        if op is LedgerOp.BOND_POST:
            if validated_payload["bond_terms_digest"] not in bond_terms_map:
                raise GenesisError(
                    f"{o_path}.payload.bond_terms_digest: unknown bond terms digest"
                )
        initial_ops.append(
            InitialLedgerOp(
                idem_key=idem,
                principal_id=principal,
                op=op,
                payload_type=expected_ptype,
                _payload=_freeze(validated_payload),
                payload_digest=computed_pdigest,
            )
        )

    # 8. Initial royalty-policy acceptances (Ruling 14 / Finding 25: verified cold-root signatures)
    raw_acceptances = top["initial_acceptances"]
    if not isinstance(raw_acceptances, list):
        raise GenesisError("genesis.initial_acceptances: expected list")
    expected_acc_domain = genesis_acceptance_domain_digest(
        protocol_id="wwaa-poc",
        log_namespace=log_ns,
        branch_id=branch_id,
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
    )
    acceptances: list[InitialAcceptance] = []
    seen_acc: set[str] = set()
    any_unsigned = False
    for idx, item in enumerate(raw_acceptances):
        ac_path = f"genesis.initial_acceptances[{idx}]"
        ac_obj = _require_exact_keys(
            item,
            frozenset(
                {
                    "acceptance_id",
                    "account_id",
                    "cold_root_key_id",
                    "role",
                    "royalty_policy_ref",
                    "acceptance_digest",
                    "signature",
                }
            ),
            ac_path,
        )
        ac_id = _require_ident(ac_obj["acceptance_id"], f"{ac_path}.acceptance_id")
        if ac_id in seen_acc:
            raise GenesisError(f"{ac_path}.acceptance_id: duplicate {ac_id!r}")
        seen_acc.add(ac_id)
        ac_acct_id = _require_ident(ac_obj["account_id"], f"{ac_path}.account_id")
        acct_entry = accounts.get(ac_acct_id)
        if (
            acct_entry is None
            or acct_entry.cold_root_key is None
            or acct_entry.keyset_commitment is None
        ):
            raise GenesisError(f"{ac_path}.account_id: unknown keyed account {ac_acct_id!r}")
        if ac_obj["cold_root_key_id"] != acct_entry.cold_root_key.key_id:
            raise GenesisError(f"{ac_path}.cold_root_key_id does not match account cold root")
        if ac_obj["role"] != acct_entry.role:
            raise GenesisError(f"{ac_path}.role does not match account role")
        pol_ref = _validate_royalty_policy_ref(ac_obj["royalty_policy_ref"], f"{ac_path}.royalty_policy_ref")
        expected_ac_digest = _derive_acceptance_digest(
            acceptance_id=ac_id,
            account_id=ac_acct_id,
            cold_root_key_id=acct_entry.cold_root_key.key_id,
            role=acct_entry.role,
            royalty_policy_ref=pol_ref,
        )
        if ac_obj["acceptance_digest"] != expected_ac_digest:
            raise GenesisError(f"{ac_path}.acceptance_digest mismatch")
        raw_sig = ac_obj["signature"]
        frozen_sig: Mapping[str, Any] | None = None
        if raw_sig is not None:
            verified_sig = _verify_acceptance_signature(
                raw_sig,
                path=ac_path,
                acceptance_id=ac_id,
                account_id=ac_acct_id,
                publisher_account_id=pol_ref["publisher_account_id"],
                cold_key=acct_entry.cold_root_key,
                policy_epoch=raw_ledger["initial_policy_epoch"],
                keyset_commitment=acct_entry.keyset_commitment,
                acceptance_digest=expected_ac_digest,
                expected_domain_digest=expected_acc_domain,
            )
            frozen_sig = _freeze(verified_sig)
        else:
            if not allow_unsigned_acceptances:
                raise GenesisError(
                    f"{ac_path}.signature: unsigned genesis acceptance refused "
                    f"(allow_unsigned_acceptances=False)"
                )
            any_unsigned = True
        acceptances.append(
            InitialAcceptance(
                acceptance_id=ac_id,
                account_id=ac_acct_id,
                cold_root_key_id=acct_entry.cold_root_key.key_id,
                role=acct_entry.role,
                royalty_policy_ref=_freeze(pol_ref),
                acceptance_digest=expected_ac_digest,
                _signature=frozen_sig,
            )
        )

    # 9. Demo flags
    raw_flags = _require_exact_keys(
        top["demo_flags"],
        frozenset(
            {
                "hooks_enabled",
                "redteam_enabled",
                "signing_profile",
                "unsigned_acceptances_allowed",
            }
        ),
        "genesis.demo_flags",
    )
    hooks_enabled = _require_bool(raw_flags["hooks_enabled"], "genesis.demo_flags.hooks_enabled")
    redteam_enabled = _require_bool(
        raw_flags["redteam_enabled"], "genesis.demo_flags.redteam_enabled"
    )
    unsigned_allowed_flag = _require_bool(
        raw_flags["unsigned_acceptances_allowed"],
        "genesis.demo_flags.unsigned_acceptances_allowed",
    )
    if any_unsigned and not unsigned_allowed_flag:
        raise GenesisError(
            "genesis.demo_flags.unsigned_acceptances_allowed must be true when unsigned acceptances exist"
        )
    if not any_unsigned and unsigned_allowed_flag:
        raise GenesisError(
            "genesis.demo_flags.unsigned_acceptances_allowed must be false when all acceptances are signed"
        )
    if raw_flags["signing_profile"] != profile.value:
        raise GenesisError("genesis.demo_flags.signing_profile must match validators.signing_profile")
    flags = DemoFlags(
        hooks_enabled=hooks_enabled,
        redteam_enabled=redteam_enabled,
        signing_profile=profile.value,
        unsigned_acceptances_allowed=unsigned_allowed_flag,
    )

    canon = dumps(parsed)
    d_bytes = digest(GENESIS_DIGEST_TAG, canon)
    d_text = digest_text(d_bytes)

    return Genesis(
        schema=GENESIS_SCHEMA,
        version=GENESIS_VERSION,
        protocol_id="wwaa-poc",
        demo_only=demo_only,
        ledger=ledger_cfg,
        validators=validators_cfg,
        runtimes=MappingProxyType(runtimes),
        accounts=MappingProxyType(accounts),
        peers=peers_cfg,
        initial_bond_terms=MappingProxyType(bond_terms_map),
        initial_ledger_ops=tuple(initial_ops),
        initial_acceptances=tuple(acceptances),
        demo_flags=flags,
        raw=_freeze(parsed),
        canonical_bytes=canon,
        digest_bytes=d_bytes,
        digest_text=d_text,
    )


def _validate_genesis_peers(raw_peers: Mapping[str, Any]) -> PeerDirectory:
    def _parse_ep(item: Any, expected_id: str | None, path: str) -> PeerEndpoint:
        obj = _require_exact_keys(item, frozenset({"node_id", "address", "port", "url"}), path)
        nid = _require_ident(obj["node_id"], f"{path}.node_id")
        if expected_id is not None and nid != expected_id:
            raise GenesisError(f"{path}.node_id must match key {expected_id!r}")
        addr = obj["address"]
        if not isinstance(addr, str) or not addr or addr in {"0.0.0.0", "::", "::0", "*", "[::]"}:
            raise GenesisError(f"{path}.address: invalid or wildcard address {addr!r}")
        port = _require_int(obj["port"], f"{path}.port", minimum=1, maximum=65535)
        expected_url = f"http://{addr}:{port}"
        if obj["url"] != expected_url:
            raise GenesisError(f"{path}.url: expected {expected_url!r}, got {obj['url']!r}")
        return PeerEndpoint(node_id=nid, address=addr, port=port, url=expected_url)

    raw_nodes = raw_peers["nodes"]
    if not isinstance(raw_nodes, Mapping) or not raw_nodes:
        raise GenesisError("genesis.peers.nodes: expected non-empty mapping")
    nodes = {
        nid: _parse_ep(raw_nodes[nid], nid, f"genesis.peers.nodes.{nid}")
        for nid in sorted(raw_nodes)
    }
    sequencer = _parse_ep(raw_peers["sequencer"], None, "genesis.peers.sequencer")
    raw_vals = raw_peers["validators"]
    if not isinstance(raw_vals, Mapping) or not raw_vals:
        raise GenesisError("genesis.peers.validators: expected non-empty mapping")
    validators = {
        vid: _parse_ep(raw_vals[vid], vid, f"genesis.peers.validators.{vid}")
        for vid in sorted(raw_vals)
    }
    return PeerDirectory(
        nodes=MappingProxyType(nodes),
        sequencer=sequencer,
        validators=MappingProxyType(validators),
    )


def _validate_royalty_policy_ref(raw: Any, path: str) -> dict[str, Any]:
    obj = _require_exact_keys(
        raw,
        frozenset(
            {
                "policy_id",
                "publisher_account_id",
                "fee_amount",
                "granted_actions",
                "denied_rights",
                "fee_split",
                "pool_account_id",
                "pool_split",
                "cascade",
            }
        ),
        path,
    )
    _require_ident(obj["policy_id"], f"{path}.policy_id")
    _require_ident(obj["publisher_account_id"], f"{path}.publisher_account_id")
    try:
        parse_amount(obj["fee_amount"])
    except (CanonicalError, TypeError) as exc:
        raise GenesisError(f"{path}.fee_amount: {exc}") from exc
    for field_name in ("granted_actions", "denied_rights"):
        arr = obj[field_name]
        if not isinstance(arr, list) or any(
            not isinstance(item, str) or item not in _VALID_ACTIONS for item in arr
        ):
            raise GenesisError(f"{path}.{field_name}: invalid action list")
    if set(obj["granted_actions"]) & set(obj["denied_rights"]):
        raise GenesisError(f"{path}: granted_actions and denied_rights overlap")
    _check_bp_rows(obj["fee_split"], f"{path}.fee_split")
    _check_bp_rows(obj["pool_split"], f"{path}.pool_split")
    fee_payees = {row["payee_account_id"] for row in obj["fee_split"]}
    if obj["pool_account_id"] not in fee_payees:
        raise GenesisError(f"{path}.pool_account_id: must appear in fee_split")
    if obj["cascade"] != "NONE":
        raise GenesisError(f"{path}.cascade: expected 'NONE'")
    return dict(obj)


def _check_bp_rows(rows: Any, path: str) -> None:
    if not isinstance(rows, list) or not rows:
        raise GenesisError(f"{path}: expected non-empty list")
    total = 0
    seen: set[str] = set()
    for idx, row in enumerate(rows):
        entry = _require_exact_keys(
            row, frozenset({"payee_account_id", "basis_points"}), f"{path}[{idx}]"
        )
        payee = _require_ident(entry["payee_account_id"], f"{path}[{idx}].payee_account_id")
        if payee in seen:
            raise GenesisError(f"{path}[{idx}]: duplicate payee {payee!r}")
        seen.add(payee)
        bp = _require_int(entry["basis_points"], f"{path}[{idx}].basis_points", minimum=0, maximum=10000)
        total += bp
    if total != 10000:
        raise GenesisError(f"{path}: basis points must sum to 10000, got {total}")


def canonical_bytes(
    record: Genesis | Mapping[str, Any],
    *,
    allow_unsigned_acceptances: bool = False,
) -> bytes:
    """Return RFC 8785 canonical JSON bytes of a validated genesis record."""
    if isinstance(record, Genesis):
        return record.canonical_bytes
    return validate_genesis(
        record, allow_unsigned_acceptances=allow_unsigned_acceptances
    ).canonical_bytes


def genesis_digest(
    record: Genesis | Mapping[str, Any],
    *,
    allow_unsigned_acceptances: bool = False,
) -> str:
    """Return ``s512:...`` digest of a validated genesis record under ``GENESIS_DIGEST_TAG``."""
    if isinstance(record, Genesis):
        return record.digest_text
    return validate_genesis(
        record, allow_unsigned_acceptances=allow_unsigned_acceptances
    ).digest_text


def load(
    path: Path | str,
    *,
    allow_unsigned_acceptances: bool = False,
) -> Genesis:
    """Load, strictly parse, and validate ``genesis.json`` into an immutable ``Genesis``."""
    genesis_path = Path(path)
    try:
        raw = genesis_path.read_bytes()
    except OSError as exc:
        raise GenesisError(f"cannot read genesis file {genesis_path}: {exc}") from exc
    return validate_genesis(raw, allow_unsigned_acceptances=allow_unsigned_acceptances)


__all__ = [
    "GENESIS_ACCEPTANCE_TAG",
    "GENESIS_CHECKPOINT_ANCHOR_TAG",
    "GENESIS_DIGEST_TAG",
    "GENESIS_EXECUTION_DOMAIN_TAG",
    "GENESIS_POLICY_ROOT_TAG",
    "GENESIS_SCHEMA",
    "GENESIS_VERSION",
    "AcceptanceSigningMaterial",
    "AccountEntry",
    "DemoFlags",
    "Genesis",
    "GenesisError",
    "InitialAcceptance",
    "InitialLedgerOp",
    "KeyEntry",
    "LedgerConfig",
    "RuntimeEntry",
    "SeededProcedure",
    "ValidatorConfig",
    "ValidatorMember",
    "build_acceptance_signing_material",
    "build_genesis",
    "canonical_bytes",
    "derive_acceptance_digest",
    "genesis_acceptance_domain_digest",
    "genesis_digest",
    "load",
    "validate_genesis",
]

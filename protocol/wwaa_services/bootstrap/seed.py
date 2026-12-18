"""Strict seed and peer-directory validators and immutable models for bootstrap.

Honesty note:
- The seed file and peer directory are PoC deployment inputs (PLAN.md
  "Architecture", reference C2), not WWAA v5.3 specification records.
- This module is completely domain-agnostic: account identifiers, labels,
  opening balances, bonds, and royalty-policy acceptances are validated as
  generic protocol data (owners, payees, and system accounts).
- Peer addresses are always supplied by configuration (file or environment),
  never hard-coded in protocol code, and wildcard addresses are refused.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from wwaa_core.actions import LABEL_PATTERN, ActionKind
from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_amount, parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.model import ID_PATTERN
from wwaa_ledger.txtypes import EXEMPT_ACCOUNTS

from wwaa_services.bootstrap._pending_contract import (
    PEERS_SCHEMA,
    SEED_SCHEMA,
    SEED_VERSION,
)

_ID_RE = re.compile(ID_PATTERN)
_LABEL_RE = re.compile(LABEL_PATTERN)
_ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_WILDCARD_ADDRS: frozenset[str] = frozenset({"0.0.0.0", "::", "::0", "*", "[::]", "[::0]"})
_VALID_ROLES: frozenset[str] = frozenset({"owner", "payee", "system"})
_VALID_COMPARTMENTS: frozenset[str] = frozenset({"PRIVATE", "MESH", "PUBLIC_ADVISORY"})
_REQUIRED_SYSTEM_ACCOUNTS: frozenset[str] = frozenset(
    {"issuer", "commons:collector", "commons:reserve"}
)
_VALID_ACTIONS: frozenset[str] = frozenset(kind.value for kind in ActionKind)
_MAX_CONFIG_BYTES: int = 1024 * 1024


class SeedError(ValueError):
    """Raised when a seed document or peer directory fails strict validation."""


def _freeze(value: Any) -> Any:
    """Recursively wrap dicts and lists into read-only MappingProxyType / tuple views."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _require_exact_keys(
    obj: Any,
    expected: frozenset[str],
    path: str,
) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise SeedError(f"{path}: expected a JSON object")
    keys = set(obj)
    unknown = sorted(keys - expected)
    if unknown:
        raise SeedError(f"{path}: unexpected fields: {', '.join(unknown)}")
    missing = sorted(expected - keys)
    if missing:
        raise SeedError(f"{path}: missing required fields: {', '.join(missing)}")
    return obj


def _require_ident(value: Any, path: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise SeedError(f"{path}: invalid identifier {value!r}")
    return value


def _require_nonempty_str(value: Any, path: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise SeedError(f"{path}: expected non-empty string (<= {max_len} chars)")
    return value


def _require_bool(value: Any, path: str) -> bool:
    if type(value) is not bool:
        raise SeedError(f"{path}: expected a boolean")
    return value


def _require_int(value: Any, path: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise SeedError(f"{path}: expected integer in [{minimum}, {maximum}]")
    return value


def _require_amount_str(value: Any, path: str) -> tuple[str, int]:
    if not isinstance(value, str):
        raise SeedError(f"{path}: expected base-10 micro-unit string")
    try:
        parsed = parse_amount(value)
    except CanonicalError as exc:
        raise SeedError(f"{path}: {exc}") from exc
    return value, parsed


def _require_index_str(value: Any, path: str) -> tuple[str, int]:
    if not isinstance(value, str):
        raise SeedError(f"{path}: expected base-10 index string")
    try:
        parsed = parse_index(value)
    except CanonicalError as exc:
        raise SeedError(f"{path}: {exc}") from exc
    return value, parsed


def _require_address(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value or _ADDR_RE.fullmatch(value) is None:
        raise SeedError(f"{path}: invalid peer address {value!r}")
    if value in _WILDCARD_ADDRS:
        raise SeedError(f"{path}: wildcard address {value!r} is forbidden")
    return value


@dataclass(frozen=True, slots=True)
class SeedLedgerConfig:
    """Ledger asset and height-zero parameters declared in a seed."""

    asset_id: str
    exponent: int
    log_namespace: str
    branch_id: str
    issuer: str
    initial_epoch: int
    initial_policy_epoch: int


@dataclass(frozen=True, slots=True)
class SeedValidatorsConfig:
    """Validator membership list and threshold declared in a seed."""

    threshold: int
    ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SeedRuntime:
    """One agent runtime and its signer/node identifiers."""

    runtime_id: str
    node_id: str
    signer_id: str
    label: str


@dataclass(frozen=True, slots=True)
class SeedAccount:
    """One owner, payee-only, or system account declared in a seed."""

    account_id: str
    label: str
    role: str
    runtime_id: str | None
    opening_balance: str
    opening_balance_micro: int


@dataclass(frozen=True, slots=True)
class SeedBond:
    """One height-zero bond post declared in a seed."""

    bond_id: str
    account_id: str
    amount: str
    amount_micro: int
    terms: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class SeedSplitEntry:
    """One basis-point split row inside a seed royalty acceptance."""

    payee_account_id: str
    basis_points: int


@dataclass(frozen=True, slots=True)
class SeedRoyaltyAcceptance:
    """Pre-agreed royalty-policy weights accepted by keyed payees at seed."""

    acceptance_id: str
    policy_id: str
    publisher_account_id: str
    fee_amount: str
    fee_amount_micro: int
    granted_actions: tuple[str, ...]
    denied_rights: tuple[str, ...]
    fee_split: tuple[SeedSplitEntry, ...]
    pool_account_id: str
    pool_split: tuple[SeedSplitEntry, ...]
    cascade: str
    accepting_accounts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SeedExtraDelegate:
    """Optional secondary delegate key enrolled from an auxiliary holder."""

    holder_id: str
    key_name: str
    owner_account_id: str
    demo_only: bool
    optional: bool


@dataclass(frozen=True, slots=True)
class SeedProcedureContributor:
    """One upstream contributor weight row on a genesis-seeded procedure BOM."""

    contributor_id: str
    weight: int


@dataclass(frozen=True, slots=True)
class SeedProcedure:
    """One publisher ``module.procedure`` revision seeded into ``PROCEDURES`` at genesis."""

    procedure_id: str
    revision: str
    revision_num: int
    publisher_account_id: str
    compartment: str
    purpose: str
    bom_id: str
    bom_revision: str
    bom_revision_num: int
    contributors: tuple[SeedProcedureContributor, ...]
    payload: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class SeedConfig:
    """Validated, immutable seed configuration."""

    schema: str
    version: int
    protocol_id: str
    demo_only: bool
    ledger: SeedLedgerConfig
    validators: SeedValidatorsConfig
    runtimes: tuple[SeedRuntime, ...]
    accounts: tuple[SeedAccount, ...]
    bonds: tuple[SeedBond, ...]
    royalty_acceptances: tuple[SeedRoyaltyAcceptance, ...]
    extra_delegates: tuple[SeedExtraDelegate, ...]
    seeded_procedures: tuple[SeedProcedure, ...] = ()

    def runtime_map(self) -> dict[str, SeedRuntime]:
        """Return ``{runtime_id: SeedRuntime}``."""
        return {rt.runtime_id: rt for rt in self.runtimes}

    def account_map(self) -> dict[str, SeedAccount]:
        """Return ``{account_id: SeedAccount}``."""
        return {acct.account_id: acct for acct in self.accounts}

    def keyed_account_ids(self) -> tuple[str, ...]:
        """Return ids of all accounts that require a cold-root key (owners and payees)."""
        return tuple(acct.account_id for acct in self.accounts if acct.role in {"owner", "payee"})


@dataclass(frozen=True, slots=True)
class PeerEndpoint:
    """One non-wildcard TCP endpoint in the peer directory."""

    node_id: str
    address: str
    port: int
    url: str

    def to_dict(self) -> dict[str, Any]:
        """Return a canonicalizable dict representation."""
        return {
            "address": self.address,
            "node_id": self.node_id,
            "port": self.port,
            "url": self.url,
        }


@dataclass(frozen=True, slots=True)
class PeerDirectory:
    """Validated, immutable peer directory (nodes, sequencer, validators)."""

    nodes: Mapping[str, PeerEndpoint]
    sequencer: PeerEndpoint
    validators: Mapping[str, PeerEndpoint]

    def to_dict(self) -> dict[str, Any]:
        """Return a canonicalizable dict representation."""
        return {
            "nodes": {nid: self.nodes[nid].to_dict() for nid in sorted(self.nodes)},
            "sequencer": self.sequencer.to_dict(),
            "validators": {vid: self.validators[vid].to_dict() for vid in sorted(self.validators)},
        }


def _validate_splits(raw_rows: Any, path: str) -> tuple[SeedSplitEntry, ...]:
    if not isinstance(raw_rows, list) or not raw_rows:
        raise SeedError(f"{path}: expected a non-empty list")
    entries: list[SeedSplitEntry] = []
    seen: set[str] = set()
    total_bp = 0
    for idx, row in enumerate(raw_rows):
        row_path = f"{path}[{idx}]"
        obj = _require_exact_keys(row, frozenset({"payee_account_id", "basis_points"}), row_path)
        payee = _require_ident(obj["payee_account_id"], f"{row_path}.payee_account_id")
        if payee in seen:
            raise SeedError(f"{row_path}.payee_account_id: duplicate payee {payee!r}")
        seen.add(payee)
        bp = _require_int(obj["basis_points"], f"{row_path}.basis_points", minimum=0, maximum=10000)
        total_bp += bp
        entries.append(SeedSplitEntry(payee_account_id=payee, basis_points=bp))
    if total_bp != 10000:
        raise SeedError(f"{path}: basis points must sum to 10000, got {total_bp}")
    return tuple(entries)


def validate_seed(raw: Mapping[str, Any] | bytes) -> SeedConfig:
    """Strictly validate a seed document (dict or UTF-8 JSON bytes)."""
    if isinstance(raw, bytes):
        try:
            parsed = loads_strict(raw, reject_noncanonical=False, max_bytes=_MAX_CONFIG_BYTES)
        except CanonicalError as exc:
            raise SeedError(f"seed JSON invalid: {exc}") from exc
    elif isinstance(raw, Mapping):
        parsed = raw
    else:
        raise SeedError("seed must be a mapping or UTF-8 JSON bytes")

    if not isinstance(parsed, Mapping):
        raise SeedError("seed: expected a JSON object")
    required_top = frozenset(
        {
            "schema",
            "version",
            "protocol_id",
            "demo_only",
            "ledger",
            "validators",
            "runtimes",
            "accounts",
            "bonds",
            "royalty_acceptances",
            "extra_delegates",
        }
    )
    allowed_top = required_top | frozenset({"seeded_procedures"})
    keys = set(parsed)
    unknown_top = sorted(keys - allowed_top)
    if unknown_top:
        raise SeedError(f"seed: unexpected fields: {', '.join(unknown_top)}")
    missing_top = sorted(required_top - keys)
    if missing_top:
        raise SeedError(f"seed: missing required fields: {', '.join(missing_top)}")
    top = parsed
    if top["schema"] != SEED_SCHEMA:
        raise SeedError(f"seed.schema: expected {SEED_SCHEMA!r}, got {top['schema']!r}")
    version = _require_int(top["version"], "seed.version", minimum=1, maximum=1)
    if version != SEED_VERSION:
        raise SeedError(f"seed.version: expected {SEED_VERSION}, got {version}")
    if top["protocol_id"] != "wwaa-poc":
        raise SeedError(f"seed.protocol_id: expected 'wwaa-poc', got {top['protocol_id']!r}")
    demo_only = _require_bool(top["demo_only"], "seed.demo_only")

    # Ledger section
    raw_ledger = _require_exact_keys(
        top["ledger"],
        frozenset(
            {
                "asset_id",
                "exponent",
                "log_namespace",
                "branch_id",
                "issuer",
                "initial_epoch",
                "initial_policy_epoch",
            }
        ),
        "seed.ledger",
    )
    if raw_ledger["asset_id"] != FIXTURE_ASSET_ID:
        raise SeedError(
            f"seed.ledger.asset_id: expected {FIXTURE_ASSET_ID!r}, got {raw_ledger['asset_id']!r}"
        )
    exponent = _require_int(raw_ledger["exponent"], "seed.ledger.exponent", minimum=0, maximum=18)
    if exponent != FIXTURE_ASSET_EXPONENT:
        raise SeedError(
            f"seed.ledger.exponent: expected {FIXTURE_ASSET_EXPONENT}, got {exponent}"
        )
    log_ns = _require_ident(raw_ledger["log_namespace"], "seed.ledger.log_namespace")
    branch_id = _require_ident(raw_ledger["branch_id"], "seed.ledger.branch_id")
    issuer = _require_ident(raw_ledger["issuer"], "seed.ledger.issuer")
    _, init_epoch = _require_index_str(raw_ledger["initial_epoch"], "seed.ledger.initial_epoch")
    _, init_policy_epoch = _require_index_str(
        raw_ledger["initial_policy_epoch"], "seed.ledger.initial_policy_epoch"
    )
    if init_policy_epoch < 1:
        raise SeedError("seed.ledger.initial_policy_epoch: must be >= 1")
    ledger_cfg = SeedLedgerConfig(
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        log_namespace=log_ns,
        branch_id=branch_id,
        issuer=issuer,
        initial_epoch=init_epoch,
        initial_policy_epoch=init_policy_epoch,
    )

    # Validators section
    raw_vals = _require_exact_keys(top["validators"], frozenset({"threshold", "ids"}), "seed.validators")
    val_ids_raw = raw_vals["ids"]
    if not isinstance(val_ids_raw, list) or not val_ids_raw:
        raise SeedError("seed.validators.ids: expected a non-empty list")
    val_ids: list[str] = []
    seen_vals: set[str] = set()
    for idx, vid in enumerate(val_ids_raw):
        parsed_vid = _require_ident(vid, f"seed.validators.ids[{idx}]")
        if parsed_vid in seen_vals:
            raise SeedError(f"seed.validators.ids[{idx}]: duplicate validator id {parsed_vid!r}")
        seen_vals.add(parsed_vid)
        val_ids.append(parsed_vid)
    threshold = _require_int(
        raw_vals["threshold"], "seed.validators.threshold", minimum=1, maximum=len(val_ids)
    )
    validators_cfg = SeedValidatorsConfig(threshold=threshold, ids=tuple(val_ids))

    # Runtimes section
    raw_runtimes = top["runtimes"]
    if not isinstance(raw_runtimes, list) or not raw_runtimes:
        raise SeedError("seed.runtimes: expected a non-empty list")
    runtimes: list[SeedRuntime] = []
    seen_rt_ids: set[str] = set()
    seen_node_ids: set[str] = set()
    seen_signer_ids: set[str] = set()
    for idx, item in enumerate(raw_runtimes):
        rt_path = f"seed.runtimes[{idx}]"
        obj = _require_exact_keys(
            item, frozenset({"runtime_id", "node_id", "signer_id", "label"}), rt_path
        )
        rt_id = _require_ident(obj["runtime_id"], f"{rt_path}.runtime_id")
        node_id = _require_ident(obj["node_id"], f"{rt_path}.node_id")
        signer_id = _require_ident(obj["signer_id"], f"{rt_path}.signer_id")
        rt_label = _require_nonempty_str(obj["label"], f"{rt_path}.label")
        if rt_id in seen_rt_ids:
            raise SeedError(f"{rt_path}.runtime_id: duplicate runtime_id {rt_id!r}")
        if node_id in seen_node_ids:
            raise SeedError(f"{rt_path}.node_id: duplicate node_id {node_id!r}")
        if signer_id in seen_signer_ids:
            raise SeedError(f"{rt_path}.signer_id: duplicate signer_id {signer_id!r}")
        seen_rt_ids.add(rt_id)
        seen_node_ids.add(node_id)
        seen_signer_ids.add(signer_id)
        runtimes.append(
            SeedRuntime(runtime_id=rt_id, node_id=node_id, signer_id=signer_id, label=rt_label)
        )

    # Accounts section
    raw_accounts = top["accounts"]
    if not isinstance(raw_accounts, list) or not raw_accounts:
        raise SeedError("seed.accounts: expected a non-empty list")
    accounts: list[SeedAccount] = []
    seen_accts: set[str] = set()
    assigned_runtimes: set[str] = set()
    for idx, item in enumerate(raw_accounts):
        acct_path = f"seed.accounts[{idx}]"
        obj = _require_exact_keys(
            item,
            frozenset({"account_id", "label", "role", "runtime_id", "opening_balance"}),
            acct_path,
        )
        acct_id = _require_ident(obj["account_id"], f"{acct_path}.account_id")
        if acct_id in seen_accts:
            raise SeedError(f"{acct_path}.account_id: duplicate account_id {acct_id!r}")
        seen_accts.add(acct_id)
        acct_label = _require_nonempty_str(obj["label"], f"{acct_path}.label")
        role = obj["role"]
        if not isinstance(role, str) or role not in _VALID_ROLES:
            raise SeedError(f"{acct_path}.role: must be one of {sorted(_VALID_ROLES)}")
        bal_str, bal_int = _require_amount_str(obj["opening_balance"], f"{acct_path}.opening_balance")
        rt_ref = obj["runtime_id"]
        if role == "system":
            if acct_id not in EXEMPT_ACCOUNTS:
                raise SeedError(
                    f"{acct_path}.account_id: system account must be in {EXEMPT_ACCOUNTS}"
                )
            if rt_ref is not None:
                raise SeedError(f"{acct_path}.runtime_id: system account cannot bind a runtime")
            if bal_int != 0:
                raise SeedError(f"{acct_path}.opening_balance: system account must start at 0")
        elif role == "payee":
            if acct_id in EXEMPT_ACCOUNTS:
                raise SeedError(f"{acct_path}.account_id: exempt account cannot have role 'payee'")
            if rt_ref is not None:
                raise SeedError(f"{acct_path}.runtime_id: payee-only account cannot bind a runtime")
        else:  # owner
            if acct_id in EXEMPT_ACCOUNTS:
                raise SeedError(f"{acct_path}.account_id: exempt account cannot have role 'owner'")
            if rt_ref is not None:
                rt_ref = _require_ident(rt_ref, f"{acct_path}.runtime_id")
                if rt_ref not in seen_rt_ids:
                    raise SeedError(f"{acct_path}.runtime_id: unknown runtime {rt_ref!r}")
                if rt_ref in assigned_runtimes:
                    raise SeedError(
                        f"{acct_path}.runtime_id: runtime {rt_ref!r} assigned to multiple owners"
                    )
                assigned_runtimes.add(rt_ref)
        accounts.append(
            SeedAccount(
                account_id=acct_id,
                label=acct_label,
                role=role,
                runtime_id=rt_ref,
                opening_balance=bal_str,
                opening_balance_micro=bal_int,
            )
        )

    missing_sys = sorted(_REQUIRED_SYSTEM_ACCOUNTS - seen_accts)
    if missing_sys:
        raise SeedError(f"seed.accounts: missing required system accounts: {', '.join(missing_sys)}")

    account_by_id = {acct.account_id: acct for acct in accounts}
    if not any(acct.role == "owner" for acct in accounts):
        raise SeedError("seed.accounts: at least one owner account is required")

    # Bonds section
    raw_bonds = top["bonds"]
    if not isinstance(raw_bonds, list):
        raise SeedError("seed.bonds: expected a list")
    bonds: list[SeedBond] = []
    seen_bonds: set[str] = set()
    bonded_per_acct: dict[str, int] = {}
    for idx, item in enumerate(raw_bonds):
        b_path = f"seed.bonds[{idx}]"
        obj = _require_exact_keys(
            item, frozenset({"bond_id", "account_id", "amount", "terms"}), b_path
        )
        bond_id = _require_ident(obj["bond_id"], f"{b_path}.bond_id")
        if bond_id in seen_bonds:
            raise SeedError(f"{b_path}.bond_id: duplicate bond_id {bond_id!r}")
        seen_bonds.add(bond_id)
        acct_id = _require_ident(obj["account_id"], f"{b_path}.account_id")
        acct = account_by_id.get(acct_id)
        if acct is None or acct.role != "owner":
            raise SeedError(f"{b_path}.account_id: bond account {acct_id!r} must be an owner account")
        amt_str, amt_int = _require_amount_str(obj["amount"], f"{b_path}.amount")
        if amt_int <= 0:
            raise SeedError(f"{b_path}.amount: bond amount must be > 0")
        bonded_per_acct[acct_id] = bonded_per_acct.get(acct_id, 0) + amt_int
        if bonded_per_acct[acct_id] > acct.opening_balance_micro:
            raise SeedError(
                f"{b_path}.amount: total bonds ({bonded_per_acct[acct_id]}) exceed "
                f"opening_balance ({acct.opening_balance_micro}) for {acct_id!r}"
            )
        try:
            validated_terms = validate("bond.terms", dict(obj["terms"]))
        except (SchemaError, TypeError, ValueError) as exc:
            raise SeedError(f"{b_path}.terms: {exc}") from exc
        if (
            validated_terms["asset_id"] != ledger_cfg.asset_id
            or validated_terms["exponent"] != ledger_cfg.exponent
        ):
            raise SeedError(f"{b_path}.terms: asset/exponent must match seed.ledger")
        bonds.append(
            SeedBond(
                bond_id=bond_id,
                account_id=acct_id,
                amount=amt_str,
                amount_micro=amt_int,
                terms=_freeze(validated_terms),
            )
        )

    # Royalty acceptances section
    raw_acceptances = top["royalty_acceptances"]
    if not isinstance(raw_acceptances, list):
        raise SeedError("seed.royalty_acceptances: expected a list")
    acceptances: list[SeedRoyaltyAcceptance] = []
    seen_acc_ids: set[str] = set()
    seen_policy_ids: set[str] = set()
    keyed_ids = {acct.account_id for acct in accounts if acct.role in {"owner", "payee"}}
    for idx, item in enumerate(raw_acceptances):
        a_path = f"seed.royalty_acceptances[{idx}]"
        obj = _require_exact_keys(
            item,
            frozenset(
                {
                    "acceptance_id",
                    "policy_id",
                    "publisher_account_id",
                    "fee_amount",
                    "granted_actions",
                    "denied_rights",
                    "fee_split",
                    "pool_account_id",
                    "pool_split",
                    "cascade",
                    "accepting_accounts",
                }
            ),
            a_path,
        )
        acc_id = _require_ident(obj["acceptance_id"], f"{a_path}.acceptance_id")
        if acc_id in seen_acc_ids:
            raise SeedError(f"{a_path}.acceptance_id: duplicate acceptance_id {acc_id!r}")
        seen_acc_ids.add(acc_id)
        pol_id = _require_ident(obj["policy_id"], f"{a_path}.policy_id")
        if pol_id in seen_policy_ids:
            raise SeedError(f"{a_path}.policy_id: duplicate policy_id {pol_id!r}")
        seen_policy_ids.add(pol_id)
        pub_id = _require_ident(obj["publisher_account_id"], f"{a_path}.publisher_account_id")
        if pub_id not in account_by_id or account_by_id[pub_id].role != "owner":
            raise SeedError(f"{a_path}.publisher_account_id: unknown owner {pub_id!r}")
        fee_str, fee_int = _require_amount_str(obj["fee_amount"], f"{a_path}.fee_amount")
        granted = _validate_action_list(obj["granted_actions"], f"{a_path}.granted_actions")
        denied = _validate_action_list(obj["denied_rights"], f"{a_path}.denied_rights")
        if set(granted) & set(denied):
            raise SeedError(f"{a_path}: granted_actions and denied_rights must be disjoint")
        fee_split = _validate_splits(obj["fee_split"], f"{a_path}.fee_split")
        pool_id = _require_ident(obj["pool_account_id"], f"{a_path}.pool_account_id")
        fee_payees = {row.payee_account_id for row in fee_split}
        if pool_id not in fee_payees:
            raise SeedError(f"{a_path}.pool_account_id: must appear in fee_split")
        for row in fee_split:
            if row.payee_account_id != pool_id and row.payee_account_id not in account_by_id:
                raise SeedError(
                    f"{a_path}.fee_split: unknown payee account {row.payee_account_id!r}"
                )
        pool_split = _validate_splits(obj["pool_split"], f"{a_path}.pool_split")
        pool_payees = {row.payee_account_id for row in pool_split}
        for payee_id in pool_payees:
            if payee_id not in keyed_ids:
                raise SeedError(
                    f"{a_path}.pool_split: payee {payee_id!r} must be a keyed owner or payee account"
                )
        if obj["cascade"] != "NONE":
            raise SeedError(f"{a_path}.cascade: expected 'NONE'")
        raw_accepting = obj["accepting_accounts"]
        if not isinstance(raw_accepting, list) or not raw_accepting:
            raise SeedError(f"{a_path}.accepting_accounts: expected non-empty list")
        accepting: list[str] = []
        seen_accepting: set[str] = set()
        eligible_acceptors = (fee_payees | pool_payees) & keyed_ids
        for aidx, aid in enumerate(raw_accepting):
            parsed_aid = _require_ident(aid, f"{a_path}.accepting_accounts[{aidx}]")
            if parsed_aid in seen_accepting:
                raise SeedError(f"{a_path}.accepting_accounts: duplicate account {parsed_aid!r}")
            if parsed_aid not in eligible_acceptors:
                raise SeedError(
                    f"{a_path}.accepting_accounts: {parsed_aid!r} must be a keyed payee in the split"
                )
            seen_accepting.add(parsed_aid)
            accepting.append(parsed_aid)
        acceptances.append(
            SeedRoyaltyAcceptance(
                acceptance_id=acc_id,
                policy_id=pol_id,
                publisher_account_id=pub_id,
                fee_amount=fee_str,
                fee_amount_micro=fee_int,
                granted_actions=granted,
                denied_rights=denied,
                fee_split=fee_split,
                pool_account_id=pool_id,
                pool_split=pool_split,
                cascade="NONE",
                accepting_accounts=tuple(accepting),
            )
        )

    # Extra delegates section
    raw_extras = top["extra_delegates"]
    if not isinstance(raw_extras, list):
        raise SeedError("seed.extra_delegates: expected a list")
    extras: list[SeedExtraDelegate] = []
    seen_extras: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_extras):
        e_path = f"seed.extra_delegates[{idx}]"
        obj = _require_exact_keys(
            item,
            frozenset({"holder_id", "key_name", "owner_account_id", "demo_only", "optional"}),
            e_path,
        )
        holder_id = _require_ident(obj["holder_id"], f"{e_path}.holder_id")
        key_name = _require_ident(obj["key_name"], f"{e_path}.key_name")
        owner_id = _require_ident(obj["owner_account_id"], f"{e_path}.owner_account_id")
        if owner_id not in account_by_id or account_by_id[owner_id].role != "owner":
            raise SeedError(f"{e_path}.owner_account_id: unknown owner {owner_id!r}")
        is_demo = _require_bool(obj["demo_only"], f"{e_path}.demo_only")
        is_opt = _require_bool(obj["optional"], f"{e_path}.optional")
        pair = (holder_id, key_name)
        if pair in seen_extras:
            raise SeedError(f"{e_path}: duplicate extra delegate {pair!r}")
        seen_extras.add(pair)
        extras.append(
            SeedExtraDelegate(
                holder_id=holder_id,
                key_name=key_name,
                owner_account_id=owner_id,
                demo_only=is_demo,
                optional=is_opt,
            )
        )

    # Seeded procedures section (Ruling 13: publisher's own module.procedure rev 1)
    raw_procs = top.get("seeded_procedures", [])
    if not isinstance(raw_procs, list):
        raise SeedError("seed.seeded_procedures: expected a list")
    seeded_procedures: list[SeedProcedure] = []
    seen_procs: set[tuple[str, str, int]] = set()
    for idx, item in enumerate(raw_procs):
        p_path = f"seed.seeded_procedures[{idx}]"
        obj = _require_exact_keys(
            item,
            frozenset(
                {
                    "procedure_id",
                    "revision",
                    "publisher_account_id",
                    "compartment",
                    "purpose",
                    "bom_id",
                    "bom_revision",
                    "contributors",
                    "payload",
                }
            ),
            p_path,
        )
        proc_id = _require_ident(obj["procedure_id"], f"{p_path}.procedure_id")
        rev_str, rev_num = _require_index_str(obj["revision"], f"{p_path}.revision")
        if rev_num < 1:
            raise SeedError(f"{p_path}.revision: must be >= 1")
        pub_id = _require_ident(obj["publisher_account_id"], f"{p_path}.publisher_account_id")
        if pub_id not in account_by_id or account_by_id[pub_id].role != "owner":
            raise SeedError(f"{p_path}.publisher_account_id: unknown owner {pub_id!r}")
        compartment = obj["compartment"]
        if not isinstance(compartment, str) or compartment not in _VALID_COMPARTMENTS:
            raise SeedError(
                f"{p_path}.compartment: must be one of {sorted(_VALID_COMPARTMENTS)}"
            )
        purpose = obj["purpose"]
        if not isinstance(purpose, str) or _LABEL_RE.fullmatch(purpose) is None:
            raise SeedError(f"{p_path}.purpose: invalid namespaced label {purpose!r}")
        bom_id = _require_ident(obj["bom_id"], f"{p_path}.bom_id")
        bom_rev_str, bom_rev_num = _require_index_str(obj["bom_revision"], f"{p_path}.bom_revision")
        if bom_rev_num < 1:
            raise SeedError(f"{p_path}.bom_revision: must be >= 1")
        raw_contribs = obj["contributors"]
        if not isinstance(raw_contribs, list) or not raw_contribs:
            raise SeedError(f"{p_path}.contributors: expected a non-empty list")
        contribs: list[SeedProcedureContributor] = []
        seen_contribs: set[str] = set()
        for cidx, crow in enumerate(raw_contribs):
            c_path = f"{p_path}.contributors[{cidx}]"
            c_obj = _require_exact_keys(crow, frozenset({"contributor_id", "weight"}), c_path)
            cid = _require_ident(c_obj["contributor_id"], f"{c_path}.contributor_id")
            if cid in seen_contribs:
                raise SeedError(f"{c_path}.contributor_id: duplicate contributor {cid!r}")
            if cid not in keyed_ids:
                raise SeedError(
                    f"{c_path}.contributor_id: contributor {cid!r} must be a keyed owner or payee"
                )
            seen_contribs.add(cid)
            weight = _require_int(
                c_obj["weight"], f"{c_path}.weight", minimum=0, maximum=2**53 - 1
            )
            contribs.append(SeedProcedureContributor(contributor_id=cid, weight=weight))
        raw_payload = obj["payload"]
        if not isinstance(raw_payload, Mapping) or not raw_payload:
            raise SeedError(f"{p_path}.payload: expected a non-empty JSON object")
        try:
            canon_payload = loads_strict(dumps(dict(raw_payload)), reject_noncanonical=True)
        except CanonicalError as exc:
            raise SeedError(f"{p_path}.payload: {exc}") from exc
        if type(canon_payload) is not dict:
            raise SeedError(f"{p_path}.payload: expected a JSON object")
        proc_key = (pub_id, proc_id, rev_num)
        if proc_key in seen_procs:
            raise SeedError(f"{p_path}: duplicate seeded procedure {proc_key!r}")
        seen_procs.add(proc_key)
        seeded_procedures.append(
            SeedProcedure(
                procedure_id=proc_id,
                revision=rev_str,
                revision_num=rev_num,
                publisher_account_id=pub_id,
                compartment=compartment,
                purpose=purpose,
                bom_id=bom_id,
                bom_revision=bom_rev_str,
                bom_revision_num=bom_rev_num,
                contributors=tuple(contribs),
                payload=_freeze(canon_payload),
            )
        )

    return SeedConfig(
        schema=SEED_SCHEMA,
        version=version,
        protocol_id="wwaa-poc",
        demo_only=demo_only,
        ledger=ledger_cfg,
        validators=validators_cfg,
        runtimes=tuple(runtimes),
        accounts=tuple(accounts),
        bonds=tuple(bonds),
        royalty_acceptances=tuple(acceptances),
        extra_delegates=tuple(extras),
        seeded_procedures=tuple(seeded_procedures),
    )


def _validate_action_list(value: Any, path: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise SeedError(f"{path}: expected a list")
    out: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(value):
        if not isinstance(item, str) or item not in _VALID_ACTIONS:
            raise SeedError(f"{path}[{idx}]: unknown action kind {item!r}")
        if item in seen:
            raise SeedError(f"{path}[{idx}]: duplicate action kind {item!r}")
        seen.add(item)
        out.append(item)
    return tuple(out)


def load_seed(path: Path | str) -> SeedConfig:
    """Load and strictly validate a seed JSON file from disk."""
    seed_path = Path(path)
    try:
        raw = seed_path.read_bytes()
    except OSError as exc:
        raise SeedError(f"cannot read seed file {seed_path}: {exc}") from exc
    return validate_seed(raw)


def _validate_peer_endpoint(raw: Any, node_id: str, path: str) -> PeerEndpoint:
    obj = _require_exact_keys(raw, frozenset({"address", "port"}), path)
    address = _require_address(obj["address"], f"{path}.address")
    port = _require_int(obj["port"], f"{path}.port", minimum=1, maximum=65535)
    return PeerEndpoint(node_id=node_id, address=address, port=port, url=f"http://{address}:{port}")


def validate_peers(raw: Mapping[str, Any] | bytes | str) -> PeerDirectory:
    """Strictly validate a peer directory document (dict, JSON bytes, or JSON string)."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if isinstance(raw, bytes):
        try:
            parsed = loads_strict(raw, reject_noncanonical=False, max_bytes=_MAX_CONFIG_BYTES)
        except CanonicalError as exc:
            raise SeedError(f"peers JSON invalid: {exc}") from exc
    elif isinstance(raw, Mapping):
        parsed = raw
    else:
        raise SeedError("peers must be a mapping, JSON bytes, or JSON string")

    top = _require_exact_keys(
        parsed, frozenset({"schema", "nodes", "sequencer", "validators"}), "peers"
    )
    if top["schema"] != PEERS_SCHEMA:
        raise SeedError(f"peers.schema: expected {PEERS_SCHEMA!r}, got {top['schema']!r}")

    raw_nodes = top["nodes"]
    if not isinstance(raw_nodes, Mapping) or not raw_nodes:
        raise SeedError("peers.nodes: expected a non-empty mapping")
    nodes: dict[str, PeerEndpoint] = {}
    for nid, ep_raw in sorted(raw_nodes.items()):
        parsed_nid = _require_ident(nid, f"peers.nodes.{nid}")
        nodes[parsed_nid] = _validate_peer_endpoint(ep_raw, parsed_nid, f"peers.nodes.{parsed_nid}")

    seq_obj = _require_exact_keys(
        top["sequencer"], frozenset({"node_id", "address", "port"}), "peers.sequencer"
    )
    seq_id = _require_ident(seq_obj["node_id"], "peers.sequencer.node_id")
    seq_addr = _require_address(seq_obj["address"], "peers.sequencer.address")
    seq_port = _require_int(seq_obj["port"], "peers.sequencer.port", minimum=1, maximum=65535)
    sequencer = PeerEndpoint(
        node_id=seq_id,
        address=seq_addr,
        port=seq_port,
        url=f"http://{seq_addr}:{seq_port}",
    )

    raw_validators = top["validators"]
    if not isinstance(raw_validators, Mapping) or not raw_validators:
        raise SeedError("peers.validators: expected a non-empty mapping")
    validators: dict[str, PeerEndpoint] = {}
    for vid, ep_raw in sorted(raw_validators.items()):
        parsed_vid = _require_ident(vid, f"peers.validators.{vid}")
        validators[parsed_vid] = _validate_peer_endpoint(
            ep_raw, parsed_vid, f"peers.validators.{parsed_vid}"
        )

    return PeerDirectory(
        nodes=MappingProxyType(nodes),
        sequencer=sequencer,
        validators=MappingProxyType(validators),
    )


def load_peers(path: Path | str) -> PeerDirectory:
    """Load and strictly validate a peer-directory JSON file from disk."""
    peers_path = Path(path)
    try:
        raw = peers_path.read_bytes()
    except OSError as exc:
        raise SeedError(f"cannot read peers file {peers_path}: {exc}") from exc
    return validate_peers(raw)


__all__ = [
    "PeerDirectory",
    "PeerEndpoint",
    "SeedAccount",
    "SeedBond",
    "SeedConfig",
    "SeedError",
    "SeedExtraDelegate",
    "SeedLedgerConfig",
    "SeedProcedure",
    "SeedProcedureContributor",
    "SeedRoyaltyAcceptance",
    "SeedRuntime",
    "SeedSplitEntry",
    "SeedValidatorsConfig",
    "load_peers",
    "load_seed",
    "validate_peers",
    "validate_seed",
]

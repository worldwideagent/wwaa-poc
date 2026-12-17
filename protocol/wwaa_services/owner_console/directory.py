"""Genesis-backed directory of owner accounts, nodes, and pinned public keys.

Reads the read-only genesis JSON produced by ``bootstrap`` (mounted at
``/etc/wwaa/genesis/genesis.json``) to map owner ``account_id`` values to their
pinned cold-root public keys, keysets, enrolled nodes, and mesh URLs.

Design lineage and honesty note:
- Spec p.576 & Appendix D.2: public keys and initial policy state come from a
  public-only genesis bundle; the owner console never reads private keys.
- Because the ``BOOT`` package is built in parallel, this loader validates the
  genesis JSON strictly (rejecting floats and malformed digests) and supports a
  clear documented directory schema with ``execution_domain_digest``,
  ``accounts``, ``nodes``, and ``keys`` sections, plus optional explicit
  ``node_urls`` overrides from configuration.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import CanonicalError, loads_strict
from wwaa_core.dst import DigestError, parse_digest_text
from wwaa_core.mandates import key_id_for_record, keyset_commitment
from wwaa_core.types import SchemaError, validate


class DirectoryError(ValueError):
    """Raised when the genesis directory file is malformed or inconsistent."""


@dataclass(frozen=True, slots=True)
class NodeDirectoryEntry:
    """One owner-associated agent node reachable on the internal ``mesh`` network."""

    node_id: str
    account_id: str
    mesh_url: str
    delegate_key_ids: tuple[str, ...] = ()
    petname: str | None = None


@dataclass(frozen=True, slots=True)
class OwnerDirectoryEntry:
    """One owner account anchored in genesis."""

    account_id: str
    cold_root_key_id: str | None
    cold_root_public_key: bytes | None
    policy_epoch: str = "1"
    keyset_commitment: str | None = None
    active_policy_root: str | None = None
    node_ids: tuple[str, ...] = ()
    petname: str | None = None


@dataclass(frozen=True, slots=True)
class GenesisDirectory:
    """Immutable directory of owners, nodes, and pinned public keys."""

    execution_domain_digest: str | None = None
    owners: dict[str, OwnerDirectoryEntry] = field(default_factory=dict)
    nodes: dict[str, NodeDirectoryEntry] = field(default_factory=dict)
    keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_path: Path | None = None

    def owner_for(self, account_id: str) -> OwnerDirectoryEntry | None:
        """Look up one owner account entry by ``account_id``."""
        return self.owners.get(account_id)

    def node_for(self, node_id: str) -> NodeDirectoryEntry | None:
        """Look up one node entry by ``node_id``."""
        return self.nodes.get(node_id)

    def nodes_for_owner(self, account_id: str) -> list[NodeDirectoryEntry]:
        """Return all registered nodes belonging to ``account_id``."""
        return [entry for entry in self.nodes.values() if entry.account_id == account_id]

    def cold_root_public_key(self, account_id: str) -> tuple[str, bytes] | None:
        """Return ``(cold_root_key_id, raw_public_key_bytes)`` if pinned in genesis."""
        entry = self.owners.get(account_id)
        if entry is None or entry.cold_root_key_id is None or entry.cold_root_public_key is None:
            return None
        return entry.cold_root_key_id, entry.cold_root_public_key

    def all_owner_ids(self) -> tuple[str, ...]:
        """Return sorted registered owner account ids."""
        return tuple(sorted(self.owners))

    def all_node_ids(self) -> tuple[str, ...]:
        """Return sorted registered node ids."""
        return tuple(sorted(self.nodes))


def _check_optional_digest(value: Any, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DirectoryError(f"{label} must be a digest string or null")
    try:
        parse_digest_text(value)
    except DigestError as exc:
        raise DirectoryError(f"invalid {label}: {exc}") from exc
    return value


def _extract_keys(raw_keys: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if raw_keys is None:
        return result
    if not isinstance(raw_keys, dict):
        raise DirectoryError("genesis 'keys' must be a JSON object")
    for declared_id, record in raw_keys.items():
        if not isinstance(declared_id, str) or not isinstance(record, dict):
            raise DirectoryError("each genesis key entry must map key_id to a key record")
        try:
            validated = validate("key", dict(record))
            computed_id = key_id_for_record(validated)
        except (SchemaError, ValueError) as exc:
            raise DirectoryError(f"invalid key record {declared_id!r}: {exc}") from exc
        if computed_id != declared_id:
            raise DirectoryError(
                f"genesis key id mismatch: declared {declared_id}, computed {computed_id}"
            )
        result[declared_id] = validated
    return result


def _parse_accounts(
    raw_accounts: Any,
    keys: Mapping[str, dict[str, Any]],
) -> dict[str, OwnerDirectoryEntry]:
    owners: dict[str, OwnerDirectoryEntry] = {}
    if raw_accounts is None:
        return owners
    items: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(raw_accounts, dict):
        for acct_id, entry in raw_accounts.items():
            if not isinstance(acct_id, str) or not isinstance(entry, dict):
                raise DirectoryError("genesis accounts map must map account_id to object")
            items.append((acct_id, entry))
    elif isinstance(raw_accounts, list):
        for entry in raw_accounts:
            if not isinstance(entry, dict) or not isinstance(entry.get("account_id"), str):
                raise DirectoryError("each genesis account entry requires string account_id")
            items.append((entry["account_id"], entry))
    else:
        raise DirectoryError("genesis 'accounts' must be an object or array")

    for acct_id, entry in items:
        policy_state = entry.get("policy_state")
        keyset = entry.get("keyset")
        policy_epoch = str(entry.get("policy_epoch", "1"))
        ks_commit = _check_optional_digest(entry.get("keyset_commitment"), "keyset_commitment")
        policy_root = _check_optional_digest(entry.get("active_policy_root"), "active_policy_root")
        cold_key_id = _check_optional_digest(entry.get("cold_root_key_id"), "cold_root_key_id")

        if isinstance(policy_state, dict):
            validated_ps = validate("account.policy_state", dict(policy_state))
            if validated_ps["account_id"] != acct_id:
                raise DirectoryError(f"policy_state account_id mismatch for {acct_id}")
            policy_epoch = validated_ps["policy_epoch"]
            ks_commit = validated_ps["keyset_commitment"]
            policy_root = validated_ps["active_policy_root"]

        if isinstance(keyset, dict):
            validated_ks = validate("keyset", dict(keyset))
            if validated_ks["account_id"] != acct_id:
                raise DirectoryError(f"keyset account_id mismatch for {acct_id}")
            cold_key_id = validated_ks["cold_root_key_id"]
            computed_commit = keyset_commitment(validated_ks)
            if ks_commit is not None and ks_commit != computed_commit:
                raise DirectoryError(f"keyset_commitment mismatch for {acct_id}")
            ks_commit = computed_commit

        cold_pk_bytes: bytes | None = None
        if cold_key_id is not None and cold_key_id in keys:
            cold_pk_bytes = bytes.fromhex(keys[cold_key_id]["public_key"])
        elif isinstance(entry.get("cold_root_key"), dict):
            validated_key = validate("key", dict(entry["cold_root_key"]))
            computed_kid = key_id_for_record(validated_key)
            if cold_key_id is not None and cold_key_id != computed_kid:
                raise DirectoryError(f"cold_root_key id mismatch for {acct_id}")
            cold_key_id = computed_kid
            cold_pk_bytes = bytes.fromhex(validated_key["public_key"])

        raw_node_ids = entry.get("node_ids") or []
        if isinstance(entry.get("node_id"), str) and entry["node_id"] not in raw_node_ids:
            raw_node_ids = [*raw_node_ids, entry["node_id"]]
        node_ids = tuple(str(n) for n in raw_node_ids)
        petname = entry.get("petname")
        if petname is not None and not isinstance(petname, str):
            raise DirectoryError(f"petname for {acct_id} must be a string")

        owners[acct_id] = OwnerDirectoryEntry(
            account_id=acct_id,
            cold_root_key_id=cold_key_id,
            cold_root_public_key=cold_pk_bytes,
            policy_epoch=policy_epoch,
            keyset_commitment=ks_commit,
            active_policy_root=policy_root,
            node_ids=node_ids,
            petname=petname,
        )
    return owners


def _parse_nodes(
    raw_nodes: Any,
    override_urls: Mapping[str, str],
) -> dict[str, NodeDirectoryEntry]:
    nodes: dict[str, NodeDirectoryEntry] = {}
    items: list[tuple[str, Mapping[str, Any]]] = []
    if raw_nodes is None:
        items = []
    elif isinstance(raw_nodes, dict):
        for nid, entry in raw_nodes.items():
            if not isinstance(nid, str) or not isinstance(entry, dict):
                raise DirectoryError("genesis nodes map must map node_id to object")
            items.append((nid, entry))
    elif isinstance(raw_nodes, list):
        for entry in raw_nodes:
            if not isinstance(entry, dict) or not isinstance(entry.get("node_id"), str):
                raise DirectoryError("each genesis node entry requires string node_id")
            items.append((entry["node_id"], entry))
    else:
        raise DirectoryError("genesis 'nodes' must be an object or array")

    for nid, entry in items:
        acct_id = entry.get("account_id")
        if not isinstance(acct_id, str) or not acct_id:
            raise DirectoryError(f"genesis node {nid!r} requires account_id")
        mesh_url = override_urls.get(nid) or entry.get("mesh_url") or f"http://{nid}:7000"
        if not isinstance(mesh_url, str) or not mesh_url.startswith(("http://", "https://")):
            raise DirectoryError(f"genesis node {nid!r} has invalid mesh_url")
        raw_delegates = entry.get("delegate_key_ids") or []
        delegate_ids: list[str] = []
        for kid in raw_delegates:
            checked = _check_optional_digest(kid, f"nodes[{nid}].delegate_key_ids")
            if checked is not None:
                delegate_ids.append(checked)
        petname = entry.get("petname")
        if petname is not None and not isinstance(petname, str):
            raise DirectoryError(f"petname for node {nid!r} must be a string")
        nodes[nid] = NodeDirectoryEntry(
            node_id=nid,
            account_id=acct_id,
            mesh_url=mesh_url.rstrip("/"),
            delegate_key_ids=tuple(delegate_ids),
            petname=petname,
        )

    for nid, url in override_urls.items():
        if nid not in nodes:
            nodes[nid] = NodeDirectoryEntry(
                node_id=nid,
                account_id=nid,
                mesh_url=url.rstrip("/"),
            )
    return nodes


def load_genesis_directory(
    genesis_path: Path | None,
    *,
    node_urls: Mapping[str, str] | None = None,
    allow_missing: bool = False,
) -> GenesisDirectory:
    """Load and validate the owner/node directory from ``genesis.json``."""
    overrides = dict(node_urls or {})
    if genesis_path is None or not genesis_path.exists():
        if allow_missing:
            nodes = _parse_nodes(None, overrides)
            return GenesisDirectory(nodes=nodes, source_path=genesis_path)
        raise DirectoryError(f"genesis file not found: {genesis_path}")

    raw_bytes = genesis_path.read_bytes()
    try:
        doc = loads_strict(raw_bytes, reject_noncanonical=False)
    except CanonicalError as exc:
        raise DirectoryError(f"genesis JSON is invalid: {exc}") from exc
    if not isinstance(doc, dict):
        raise DirectoryError("genesis JSON root must be an object")

    exec_domain = _check_optional_digest(
        doc.get("execution_domain_digest"),
        "execution_domain_digest",
    )
    keys = _extract_keys(doc.get("keys"))
    raw_accounts = doc.get("accounts") if "accounts" in doc else doc.get("owners")
    owners = _parse_accounts(raw_accounts, keys)
    nodes = _parse_nodes(doc.get("nodes"), overrides)

    # Link any node_ids referenced by nodes back into owners if missing.
    for nid, nentry in nodes.items():
        if nentry.account_id in owners:
            owner = owners[nentry.account_id]
            if nid not in owner.node_ids:
                owners[nentry.account_id] = OwnerDirectoryEntry(
                    account_id=owner.account_id,
                    cold_root_key_id=owner.cold_root_key_id,
                    cold_root_public_key=owner.cold_root_public_key,
                    policy_epoch=owner.policy_epoch,
                    keyset_commitment=owner.keyset_commitment,
                    active_policy_root=owner.active_policy_root,
                    node_ids=(*owner.node_ids, nid),
                    petname=owner.petname,
                )

    return GenesisDirectory(
        execution_domain_digest=exec_domain,
        owners=owners,
        nodes=nodes,
        keys=keys,
        source_path=genesis_path,
    )


__all__ = [
    "DirectoryError",
    "GenesisDirectory",
    "NodeDirectoryEntry",
    "OwnerDirectoryEntry",
    "load_genesis_directory",
]

"""Genesis-backed directory of owner accounts, nodes, and pinned public keys.

Thin immutable view over the frozen height-zero ``Genesis`` record loaded via
``wwaa_services.bootstrap.genesis.load``. The owner console never parses raw
genesis JSON on its own and never reads private keys.

Design lineage and honesty note:
- Spec p.576 & Appendix D.2: public keys and initial policy state come from the
  public-only genesis bundle produced by ``bootstrap`` and mounted read-only at
  ``/etc/wwaa/genesis/genesis.json``.
- Every mesh node endpoint (including standby runtimes prior to client rebind)
  comes directly from ``genesis.peer_for_node(node_id).url``; optional
  ``node_urls`` overrides remain available for test harnesses and local runs.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_services.bootstrap.genesis import Genesis, GenesisError
from wwaa_services.bootstrap.genesis import load as load_genesis


class DirectoryError(ValueError):
    """Raised when the genesis directory file is missing, invalid, or inconsistent."""


@dataclass(frozen=True, slots=True)
class NodeDirectoryEntry:
    """One agent node reachable on the internal ``mesh`` network.

    ``account_id`` is ``None`` for a standby runtime not yet bound to an owner.
    """

    node_id: str
    account_id: str | None
    mesh_url: str
    delegate_key_ids: tuple[str, ...] = ()
    petname: str | None = None


@dataclass(frozen=True, slots=True)
class OwnerDirectoryEntry:
    """One owner account anchored in ``Genesis``."""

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
    """Thin immutable directory view over a loaded ``wwaa_services.bootstrap.genesis.Genesis``."""

    execution_domain_digest: str | None = None
    owners: dict[str, OwnerDirectoryEntry] = field(default_factory=dict)
    nodes: dict[str, NodeDirectoryEntry] = field(default_factory=dict)
    keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_path: Path | None = None
    genesis: Genesis | None = None

    @classmethod
    def from_genesis(
        cls,
        genesis: Genesis,
        *,
        node_urls: Mapping[str, str] | None = None,
        source_path: Path | None = None,
    ) -> GenesisDirectory:
        """Build a ``GenesisDirectory`` view directly from a validated ``Genesis`` record."""
        overrides = {nid: url.rstrip("/") for nid, url in (node_urls or {}).items()}
        owners: dict[str, OwnerDirectoryEntry] = {}
        keys: dict[str, dict[str, Any]] = {}

        for acct in genesis.owner_accounts():
            cold_key = acct.cold_root_key
            cold_kid = cold_key.key_id if cold_key is not None else None
            cold_pk = bytes.fromhex(cold_key.public_key_hex) if cold_key is not None else None
            node_ids = (acct.node_id,) if acct.node_id is not None else ()
            owners[acct.account_id] = OwnerDirectoryEntry(
                account_id=acct.account_id,
                cold_root_key_id=cold_kid,
                cold_root_public_key=cold_pk,
                policy_epoch=str(acct.policy_epoch) if acct.policy_epoch is not None else "1",
                keyset_commitment=acct.keyset_commitment,
                active_policy_root=acct.active_policy_root,
                node_ids=node_ids,
                petname=acct.label,
            )
            keys.update(genesis.all_keys_for_account(acct.account_id))

        for payee in genesis.payee_accounts():
            keys.update(genesis.all_keys_for_account(payee.account_id))

        nodes: dict[str, NodeDirectoryEntry] = {}
        for rt in genesis.runtimes.values():
            peer = genesis.peer_for_node(rt.node_id)
            mesh_url = overrides.get(rt.node_id, peer.url).rstrip("/")
            if rt.owner_account_id is not None:
                acct = genesis.account(rt.owner_account_id)
                delegate_ids = tuple(entry.key_id for entry in acct.delegate_keys)
            else:
                delegate_ids = (rt.delegate_key.key_id,)
            keys.setdefault(rt.delegate_key.key_id, dict(rt.delegate_key.key_record))
            keys.setdefault(rt.adjudicator_key.key_id, dict(rt.adjudicator_key.key_record))
            keys.setdefault(rt.kem_key.key_id, dict(rt.kem_key.key_record))
            nodes[rt.node_id] = NodeDirectoryEntry(
                node_id=rt.node_id,
                account_id=rt.owner_account_id,
                mesh_url=mesh_url,
                delegate_key_ids=delegate_ids,
                petname=rt.label,
            )

        for nid, url in overrides.items():
            if nid not in nodes:
                nodes[nid] = NodeDirectoryEntry(
                    node_id=nid,
                    account_id=None,
                    mesh_url=url,
                )

        return cls(
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            owners=owners,
            nodes=nodes,
            keys=keys,
            source_path=source_path,
            genesis=genesis,
        )

    @property
    def sequencer_url(self) -> str | None:
        """Mesh URL of the ledger sequencer from ``Genesis``, if loaded."""
        if self.genesis is None:
            return None
        return self.genesis.peers.sequencer.url

    def owner_for(self, account_id: str) -> OwnerDirectoryEntry | None:
        """Look up one owner account entry by ``account_id``."""
        return self.owners.get(account_id)

    def node_for(self, node_id: str) -> NodeDirectoryEntry | None:
        """Look up one node entry by ``node_id``."""
        return self.nodes.get(node_id)

    def nodes_for_owner(self, account_id: str) -> list[NodeDirectoryEntry]:
        """Return all registered nodes currently bound to ``account_id``."""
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


def load_genesis_directory(
    genesis_path: Path | None,
    *,
    node_urls: Mapping[str, str] | None = None,
    allow_missing: bool = False,
) -> GenesisDirectory:
    """Load ``genesis.json`` through ``wwaa_services.bootstrap.genesis.load``."""
    overrides = {nid: url.rstrip("/") for nid, url in (node_urls or {}).items()}
    if genesis_path is None or not genesis_path.exists():
        if allow_missing:
            nodes = {
                nid: NodeDirectoryEntry(node_id=nid, account_id=None, mesh_url=url)
                for nid, url in overrides.items()
            }
            return GenesisDirectory(nodes=nodes, source_path=genesis_path, genesis=None)
        raise DirectoryError(f"genesis file not found: {genesis_path}")

    try:
        genesis = load_genesis(genesis_path)
    except GenesisError as exc:
        raise DirectoryError(f"invalid genesis record {genesis_path}: {exc}") from exc

    return GenesisDirectory.from_genesis(genesis, node_urls=overrides, source_path=genesis_path)


__all__ = [
    "DirectoryError",
    "GenesisDirectory",
    "NodeDirectoryEntry",
    "OwnerDirectoryEntry",
    "load_genesis_directory",
]

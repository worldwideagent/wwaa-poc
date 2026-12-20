"""Adapt the frozen bootstrap genesis record to inspector verification inputs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wwaa_ledger.quorum import validator_set_digest

from wwaa_services.bootstrap import Genesis, genesis_digest, load


@dataclass(frozen=True, slots=True)
class VerificationAnchors:
    """Public trust anchors, peer readers, and recomputed genesis identifiers."""

    validator_set: dict[str, Any]
    key_records: dict[str, dict[str, Any]]
    execution_domain_digest: str
    genesis_digest: str
    validator_set_digest: str
    node_urls: dict[str, str]
    ledger_url: str
    demo_hooks_enabled: bool
    genesis: Genesis | None = None

    @classmethod
    def from_genesis(cls, genesis: Genesis) -> VerificationAnchors:
        """Build anchors exclusively through the frozen Genesis accessors."""
        return cls(
            validator_set=genesis.validators.validator_set,
            key_records=genesis.validator_keys_by_id(),
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            genesis_digest=genesis_digest(genesis.to_dict()),
            validator_set_digest=validator_set_digest(genesis.validators.validator_set),
            node_urls={node_id: peer.url for node_id, peer in genesis.peers.nodes.items()},
            ledger_url=genesis.peers.sequencer.url,
            demo_hooks_enabled=genesis.demo_flags.hooks_enabled,
            genesis=genesis,
        )

    @classmethod
    def load(cls, path: str | Path) -> VerificationAnchors:
        """Load the exact canonical bootstrap artifact through its strict loader."""
        return cls.from_genesis(load(path))

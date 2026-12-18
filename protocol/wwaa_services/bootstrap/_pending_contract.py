"""Pending contract constants for package BOOT.

Honesty note:
- Amendment 2 froze all five genesis domain tags (``genesis``,
  ``execution_domain``, ``genesis.policy_root``, ``genesis.checkpoint_anchor``,
  and ``genesis.acceptance``) in ``wwaa_core.dst.DOMAIN_TYPES`` and Amendment 3
  froze ``module.procedure`` in ``wwaa_core.types``. All five tag constants have
  been removed from this shim; ``genesis.py`` calls ``wwaa_core.dst.tag_for``
  directly.
- What remains here are non-wire PoC deployment-artifact schema names, versions,
  and per-holder public hand-off filenames that ``CONTRACTS.md`` Amendment 2
  explicitly notes are not registered in ``wwaa_core.dst`` or ``wwaa_core.types``:
  - ``GENESIS_SCHEMA``, ``GENESIS_VERSION``: height-zero genesis deployment file.
  - ``SEED_SCHEMA``, ``SEED_VERSION``: deployment seed input file.
  - ``PEERS_SCHEMA``: deployment peer-directory input file.
  - ``VALIDATOR_PUBLIC_SCHEMA``, ``VALIDATOR_PUBLIC_FILENAME``: validator public
    hand-off record consumed by ``ledger_node.validator.keystore``.
  - ``SIGNER_PUBLIC_FILENAME``, ``COLD_PUBLIC_FILENAME``,
    ``ACTOR_PUBLIC_FILENAME``: per-holder public key hand-off filenames.
  - ``COLD_ACCEPTANCES_SCHEMA``, ``COLD_ACCEPTANCES_FILENAME``: Ruling 14
    (Finding 25) public hand-off file carrying cold-root-signed height-zero
    royalty acceptances (pending ``cold_device`` export change request).
"""

from __future__ import annotations

GENESIS_SCHEMA: str = "wwaa-poc/genesis/1"
GENESIS_VERSION: int = 1

SEED_SCHEMA: str = "wwaa-poc/seed/1"
SEED_VERSION: int = 1

PEERS_SCHEMA: str = "wwaa-poc/peers/1"

VALIDATOR_PUBLIC_SCHEMA: str = "wwaa-poc/validator.public_record/1"
VALIDATOR_PUBLIC_FILENAME: str = "validator_public_key.json"

COLD_ACCEPTANCES_SCHEMA: str = "wwaa-poc/cold.acceptances/1"
COLD_ACCEPTANCES_FILENAME: str = "cold_acceptances.json"

SIGNER_PUBLIC_FILENAME: str = "public_keys.json"
COLD_PUBLIC_FILENAME: str = "cold_public_keys.json"
ACTOR_PUBLIC_FILENAME: str = "actor_public_keys.json"

__all__ = [
    "ACTOR_PUBLIC_FILENAME",
    "COLD_ACCEPTANCES_FILENAME",
    "COLD_ACCEPTANCES_SCHEMA",
    "COLD_PUBLIC_FILENAME",
    "GENESIS_SCHEMA",
    "GENESIS_VERSION",
    "PEERS_SCHEMA",
    "SEED_SCHEMA",
    "SEED_VERSION",
    "SIGNER_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_SCHEMA",
]

"""Pending contract constants for package BOOT.

Honesty note:
- ``wwaa_core.dst`` currently registers tags for wire records and three domain
  types (``app_schema``, ``merkle.root``, ``sealed.kdf``) and does not yet
  register a tag for the height-zero genesis record or its derived height-zero
  anchors.
- Per the BOOT brief, these domain tags live here until the integrator accepts
  the corresponding change requests (CR-BOOT-01..CR-BOOT-05) into
  ``wwaa_core.dst``. All hashing still uses ``wwaa_core.dst.digest``
  (``SHAKE256(u8(len(tag)) || tag || data)``, 64 bytes) and
  ``wwaa_core.dst.digest_text`` (``s512:<128 lower-case hex>``).
- ``CONTRACTS.md`` records that the preimage of ``execution_domain_digest`` is
  not yet frozen; ``GENESIS_EXECUTION_DOMAIN_TAG`` defines the deterministic
  PoC height-zero preimage until frozen in ``wwaa_core``.
"""

from __future__ import annotations

GENESIS_SCHEMA: str = "wwaa-poc/genesis/1"
GENESIS_VERSION: int = 1

SEED_SCHEMA: str = "wwaa-poc/seed/1"
SEED_VERSION: int = 1

PEERS_SCHEMA: str = "wwaa-poc/peers/1"

VALIDATOR_PUBLIC_SCHEMA: str = "wwaa-poc/validator.public_record/1"
VALIDATOR_PUBLIC_FILENAME: str = "validator_public_key.json"

SIGNER_PUBLIC_FILENAME: str = "public_keys.json"
COLD_PUBLIC_FILENAME: str = "cold_public_keys.json"
ACTOR_PUBLIC_FILENAME: str = "actor_public_keys.json"

# Pending digest tags (CR-BOOT-01 .. CR-BOOT-05).
GENESIS_DIGEST_TAG: str = "wwaa-poc/v1/genesis"
GENESIS_EXECUTION_DOMAIN_TAG: str = "wwaa-poc/v1/execution_domain"
GENESIS_POLICY_ROOT_TAG: str = "wwaa-poc/v1/genesis.policy_root"
GENESIS_CHECKPOINT_ANCHOR_TAG: str = "wwaa-poc/v1/genesis.checkpoint_anchor"
GENESIS_ACCEPTANCE_TAG: str = "wwaa-poc/v1/genesis.acceptance"

__all__ = [
    "ACTOR_PUBLIC_FILENAME",
    "COLD_PUBLIC_FILENAME",
    "GENESIS_ACCEPTANCE_TAG",
    "GENESIS_CHECKPOINT_ANCHOR_TAG",
    "GENESIS_DIGEST_TAG",
    "GENESIS_EXECUTION_DOMAIN_TAG",
    "GENESIS_POLICY_ROOT_TAG",
    "GENESIS_SCHEMA",
    "GENESIS_VERSION",
    "PEERS_SCHEMA",
    "SEED_SCHEMA",
    "SEED_VERSION",
    "SIGNER_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_SCHEMA",
]

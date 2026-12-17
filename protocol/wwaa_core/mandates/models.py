"""Data models for signed mandates and block-attested account state snapshots.

Spec alignment and PoC departures:
- Mandate fields follow the 19-field sketch in WWAA v5.3 p.555 plus the PoC
  ``attenuation`` extension (Appendix D.5; sub-agent mandate chains are a
  PoC extension modelled on RGT-005 / RGT-007 pp.108-109 and RES-010 p.375).
- Account policy state and keysets come from block-attested snapshots
  (spec p.576, Review U-09), never from the envelope or the mandate itself.
- Domain-agnostic: contains no application-domain vocabulary.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from wwaa_core.errors import ReasonCode


@dataclass(frozen=True)
class SignedMandate:
    """A root or child mandate body paired with its detached signature block.

    ``body`` is a validated ``auth.mandate`` or ``auth.child_mandate`` dict.
    ``signature`` is a validated ``signature.block`` dict whose ``ctx`` binds
    the mandate's signature-free digest (Review U-06).
    """

    body: Mapping[str, Any]
    signature: Mapping[str, Any]


@dataclass(frozen=True)
class PolicyWatermark:
    """Freshness watermark for block-attested account policy state.

    Follows WWAA v5.3 p.111 and CRY-034 (p.449): when cached status exceeds
    ``max_status_age`` ledger logical epochs (hours) — or is absent —
    verification must return INDETERMINATE with sub-state STALE rather than
    inferring revocation.

    ``observed_epoch`` and ``max_status_age`` are measured on the ledger's
    logical clock (hours), never on the account's ``policy_epoch`` counter.
    """

    observed_epoch: int
    max_status_age: int
    checkpoint_digest: str

    @property
    def observed_ledger_epoch(self) -> int:
        """Explicit ledger-clock alias for ``observed_epoch``."""
        return self.observed_epoch


@dataclass(frozen=True)
class AccountStateSnapshot:
    """Block-attested account policy state and enrolled key material.

    Keys, suites, and the active policy epoch are read exclusively from this
    snapshot (Review U-07, U-09), never trusted from an inbound envelope or
    mandate.
    """

    policy_state: Mapping[str, Any]
    keyset: Mapping[str, Any]
    keys: Mapping[str, Mapping[str, Any]]
    delegate_bindings: Mapping[str, str | frozenset[str]] = field(default_factory=dict)
    active_writer_fence: str | None = None


@dataclass(frozen=True)
class MandateVerificationResult:
    """Result of verifying a mandate chain against an account-state snapshot.

    ``valid`` is ``True`` only when ``reason_codes`` is empty. ``effective_mandate``
    is the leaf mandate body (already checked to be attenuated within every
    ancestor) when structurally parseable; callers must still inspect ``valid``
    and ``reason_codes``.
    """

    valid: bool
    reason_codes: tuple[ReasonCode, ...]
    mandate_digests: tuple[str, ...]
    effective_mandate: dict[str, Any] | None = None
    leaf_delegate_key_id: str | None = None

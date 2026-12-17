"""Pending contract extensions needed by ``wwaa_core.broker``.

This module holds data structures that are not yet frozen in package 0B's
``wwaa_core.types``. Do not edit frozen contract files directly; each item
here is filed under CHANGE REQUESTS in the GATE work-package report.

Items:
1. ``RightsGrant``: No ``rights.grant`` wire record exists yet in
   ``wwaa_core.types``. This dataclass models the rights-grant fields needed
   by the gate for AI training, redistribution, and consult-only module
   citation enforcement (WWAA v5.3 RGT-004/007/010/012 pp.107-110, Attack 4.6).
2. ``SignerKeyRecord`` and ``StatelessSignRequest``: ``signer.request`` in
   ``wwaa_core.types.signing`` carries only mandate-chain digests in
   ``evidence.mandate_chain`` and no payload body or amount. These companion
   wrappers let the isolated signer pass the resolved mandate chain, payload
   body, amount, and key role into ``recheck_stateless``.
3. ``PinnedTermsEntry``: pairs a validated ``terms`` wire record with its
   quote/terms expiry epoch, integer carry buffer, and any consented quote
   digests bound to consult-only modules.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.types.signing import KeyRole, SignerOp


@dataclass(frozen=True)
class RightsGrant:
    """Rights grant policy for a resource or module (pending ``rights.grant`` wire type).

    Follows WWAA v5.3 RGT-004/007/012 (pp.107-110):
    - ``AI_TRAINING`` and ``REDISTRIBUTE`` default to denied unless explicitly
      present in ``allowed_actions`` and absent from ``denied_actions``.
    - A ``consult_only`` module requires an explicit consented quote digest
      bound in the pinned terms or grant before it may be cited or executed.
    """

    resource_digest: str
    allowed_actions: frozenset[str] = frozenset()
    denied_actions: frozenset[str] = frozenset({"AI_TRAINING", "REDISTRIBUTE"})
    consult_only: bool = False
    requires_consented_quote: bool = False
    consented_quote_digest: str | None = None


@dataclass(frozen=True)
class PinnedTermsEntry:
    """A pinned ``terms`` record paired with its ledger expiry epoch and integer carry buffer.

    The gate validates ``terms`` against ``wwaa_core.types`` and inspects ONLY
    typed protocol fields (``asset_id``, ``price``, ``fees``, ``holds``,
    ``rights_dependencies``). It never reads ``terms['app_terms']['body']``.
    ``expires_at`` is a ledger logical clock epoch (hours), never a ``policy_epoch``.
    """

    terms: Mapping[str, Any]
    expires_at: int | None = None
    carry_amount: int = 0
    consented_quote_digests: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if isinstance(self.carry_amount, bool) or not isinstance(self.carry_amount, int) or self.carry_amount < 0:
            raise ValueError("carry_amount must be a non-negative integer")
        if self.expires_at is not None and (
            isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int) or self.expires_at < 0
        ):
            raise ValueError("expires_at must be a non-negative integer or None")


@dataclass(frozen=True)
class SignerKeyRecord:
    """Enrolled key record paired with its role and socket operation allow-list."""

    key_record: Mapping[str, Any]
    role: KeyRole
    allowed_ops: frozenset[SignerOp] | None = None


@dataclass(frozen=True)
class StatelessSignRequest:
    """A ``signer.request`` paired with stateless evidence for ``recheck_stateless``.

    Epoch separation:
    - ``ledger_epoch`` (alias ``current_epoch``): ledger logical clock (hours),
      compared only with validity windows and mandate expiries.
    - ``policy_epoch``: optional account policy counter, compared only with
      signed-context ``policy_epoch`` fields.
    """

    request: Mapping[str, Any] | bytes
    ledger_epoch: int | None = None
    current_epoch: int | None = None
    policy_epoch: int | None = None
    payload_type: str | None = None
    payload_body: Mapping[str, Any] | bytes | None = None
    mandate_chain: Sequence[SignedMandate] | None = None
    public_keys: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    cold_root_key_id: str | None = None
    amount: int | None = None
    fee_amount: int | None = None
    asset_id: str = FIXTURE_ASSET_ID
    action_kind: str | None = None
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None

"""Pending contract extensions needed by ``wwaa_core.mandates``.

This module holds data structures that are not yet frozen in package 0B's
``wwaa_core.types``. Do not edit frozen contract files directly; each item
here is filed under CHANGE REQUESTS in the GATE work-package report.

Items:
1. ``PerActionLimit`` / ``per_action_limits``: The frozen ``auth.mandate`` and
   ``auth.child_mandate`` wire records (spec p.555) carry ``per_asset_limits``
   and ``fee_limits``, but do not carry a per-action limit table. Until an
   additive contract update adds an optional ``per_action_limits`` field to
   ``auth.mandate`` / ``auth.child_mandate``, callers may pass a companion map
   ``{(action_kind, asset_id): max_amount}`` per mandate digest so attenuation
   and gate evaluation enforce per-action narrowing as well.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_amount


@dataclass(frozen=True)
class PerActionLimit:
    """Per-action maximum amount for one asset (pending additive wire field)."""

    action_kind: str
    asset_id: str
    max_amount: int

    def __post_init__(self) -> None:
        valid_actions = {kind.value for kind in ActionKind}
        if self.action_kind not in valid_actions:
            raise ValueError(f"unknown action_kind {self.action_kind!r}")
        if not isinstance(self.asset_id, str) or not self.asset_id:
            raise ValueError("asset_id must be a non-empty string")
        if isinstance(self.max_amount, bool) or not isinstance(self.max_amount, int) or self.max_amount < 0:
            raise ValueError("max_amount must be a non-negative integer")


def normalize_per_action_limits(
    raw: Mapping[tuple[str, str], int | str] | None,
) -> dict[tuple[str, str], int]:
    """Validate and normalize a per-action limit mapping to integer micro-units."""
    if not raw:
        return {}
    valid_actions = {kind.value for kind in ActionKind}
    out: dict[tuple[str, str], int] = {}
    for (action_kind, asset_id), amount in raw.items():
        if action_kind not in valid_actions:
            raise ValueError(f"unknown action_kind {action_kind!r}")
        if not isinstance(asset_id, str) or not asset_id:
            raise ValueError("asset_id must be a non-empty string")
        if isinstance(amount, str):
            val = parse_amount(amount)
        elif isinstance(amount, int) and not isinstance(amount, bool) and amount >= 0:
            val = amount
        else:
            raise ValueError("per-action max_amount must be a non-negative integer or amount string")
        out[(action_kind, asset_id)] = val
    return out

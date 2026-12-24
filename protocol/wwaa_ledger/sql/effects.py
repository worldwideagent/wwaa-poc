"""In-memory results of one ledger operation, before they are committed.

These records are a PoC shape. The frozen wire records live in
``wwaa_core.types.ledger``; this module is what a handler returns so the
journal can post them. Amounts are integer micro-units.
"""

from __future__ import annotations

from dataclasses import dataclass

from wwaa_core.canonical import format_amount


def open_claims_wire(claims: tuple[tuple[str, int], ...]) -> list[dict[str, str]]:
    """Return a hold's open claims as they stand in the hold row and in the state digest."""
    return [{"account_ref": account, "amount": format_amount(amount)} for account, amount in claims]


@dataclass(frozen=True)
class AccountDraft:
    """Absolute ``{booked, ref}`` state of one account after an operation."""

    account_ref: str
    asset_id: str
    exponent: int
    kind: str
    booked: int
    ref_epoch: int


@dataclass(frozen=True)
class PostingDraft:
    """One unsigned posting. ``CREDIT`` increases a normal account."""

    account_ref: str
    asset_id: str
    exponent: int
    direction: str
    amount: int


@dataclass(frozen=True)
class HoldDraft:
    """Projection of one hold. Open rows match the hold and lien accounts."""

    hold_id: str
    asset_id: str
    payer_account: str
    payee_account: str | None
    hold_account: str
    lien_account: str
    bond_account: str
    principal: int
    carry: int
    reference: int
    booked: int
    ref_epoch: int
    lien_booked: int
    lien_ref: int
    opened_epoch: int
    limit_epoch: int
    funded_epoch: int
    default_action: str
    frozen_slice: int
    slice_id: str | None
    frozen_account: str | None
    status: str
    term_cid: str
    dispatch_digest: str
    budget_authority_id: str | None
    bond_lien_released: int | None = None
    # What a coverage breach left unpaid: (account, amount), sorted by account.
    open_claims: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class BondDraft:
    """Free and frozen cover for one bond, plus the schedule pinned at posting."""

    bond_account: str
    frozen_account: str
    terms_digest: str
    loss_unit: int
    cap_amount: int
    response_window: int
    claimant_account: str
    free_booked: int
    free_ref: int
    frozen_booked: int
    frozen_ref: int
    slashed_findings: int
    freeze_epoch: int | None
    freeze_decision: str | None


@dataclass(frozen=True)
class BudgetDraft:
    """One budget authority. ``in_flight`` is held plus carry; ``spent`` is settled plus fees."""

    authority_id: str
    asset_id: str
    cap: int
    held: int
    carry: int
    settled: int
    fees: int

    @property
    def in_flight(self) -> int:
        return self.held + self.carry

    @property
    def spent(self) -> int:
        return self.settled + self.fees


@dataclass(frozen=True)
class PolicyDraft:
    """Compare-and-swap result for one account's policy epoch."""

    account_id: str
    policy_epoch: int
    keyset_commitment: str
    active_policy_root: str
    predecessor_update_digest: str | None
    checkpoint_digest: str
    update_digest: str


@dataclass(frozen=True)
class Effect:
    """Everything one operation changes. Empty postings are the zero-posting operations."""

    postings: tuple[PostingDraft, ...]
    accounts: tuple[AccountDraft, ...]
    effects: dict[str, int]
    hold: HoldDraft | None = None
    bond: BondDraft | None = None
    budget: BudgetDraft | None = None
    policy: PolicyDraft | None = None
    decision_digest: str | None = None
    sweep_key: str | None = None
    clock: int | None = None

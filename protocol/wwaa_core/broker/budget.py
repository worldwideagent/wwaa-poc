"""Pure integer budget accounting per budget authority.

Spec alignment and PoC departures:
- Implements WWAA v5.3 CLI-007 (p.367) and Appendix D.6:
  ``remaining = limit - spent - in_flight`` in exact integer micro-units.
- Keyed by ``(principal_id, budget_authority_id, asset_id)``, never by hot key,
  client, or mandate id (CRY-019 p.445, CLI-007 p.367).
- A budget is NEVER reset: ``spent`` is monotonically non-decreasing, and
  confirmed reservations cannot be released or re-used.
- Single-funding per accepted ``term_cid`` (Finding 21 / Ruling 14): a
  ``PAY_HOLD`` reservation carries ``term_cid``; while in-flight or after
  confirmation, ``is_term_funded`` is ``True`` and a second reservation for the
  same ``(BudgetKey, term_cid)`` is refused. Releasing an unconfirmed
  reservation frees ``term_cid`` so a corrected retry can proceed.
- Pure functional data structures: every transition returns a new immutable
  ``BudgetLedger`` and performs zero I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from wwaa_core.errors import Decision, DecisionError, ReasonCode


class BudgetError(ValueError):
    """Invalid budget transition (duplicate id, unknown reservation, negative value)."""


@dataclass(frozen=True)
class BudgetKey:
    """Budget authority coordinate: principal, authority id, and asset id."""

    principal_id: str
    budget_authority_id: str
    asset_id: str

    def __post_init__(self) -> None:
        if not self.principal_id or not self.budget_authority_id or not self.asset_id:
            raise BudgetError("BudgetKey identifiers must be non-empty strings")


@dataclass(frozen=True)
class BudgetReservation:
    """One in-flight all-in budget reservation produced by the gate on ALLOW."""

    reservation_id: str
    key: BudgetKey
    operation_id: str
    amount: int
    fee_amount: int = 0
    term_cid: str | None = None

    def __post_init__(self) -> None:
        if not self.reservation_id or not self.operation_id:
            raise BudgetError("reservation_id and operation_id must be non-empty")
        _require_non_negative_int(self.amount, "amount")
        _require_non_negative_int(self.fee_amount, "fee_amount")
        if self.term_cid is not None and (not isinstance(self.term_cid, str) or not self.term_cid):
            raise BudgetError("term_cid must be a non-empty string or None")


@dataclass(frozen=True)
class BudgetSummary:
    """Snapshot of integer capacity for one ``BudgetKey`` against a mandate limit."""

    key: BudgetKey
    limit: int
    spent: int
    in_flight: int
    remaining: int


@dataclass(frozen=True)
class BudgetLedger:
    """Immutable spent and in-flight budget state across budget authorities.

    Intentionally exposes no reset method. Once a reservation is confirmed into
    ``spent``, its id is recorded in ``confirmed_ids`` (and any ``term_cid`` in
    ``confirmed_term_cids``) and its spent amount never decreases.
    """

    spent: tuple[tuple[BudgetKey, int], ...] = field(default_factory=tuple)
    reservations: tuple[tuple[str, BudgetReservation], ...] = field(default_factory=tuple)
    confirmed_ids: frozenset[str] = field(default_factory=frozenset)
    confirmed_term_cids: frozenset[tuple[BudgetKey, str]] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        seen_keys: set[BudgetKey] = set()
        for key, amount in self.spent:
            if key in seen_keys:
                raise BudgetError(f"duplicate spent entry for {key}")
            seen_keys.add(key)
            _require_non_negative_int(amount, "spent amount")
        seen_res: set[str] = set()
        seen_terms: set[tuple[BudgetKey, str]] = set()
        for res_id, res in self.reservations:
            if res_id != res.reservation_id:
                raise BudgetError("reservation key does not match reservation_id")
            if res_id in seen_res:
                raise BudgetError(f"duplicate reservation_id {res_id!r}")
            if res_id in self.confirmed_ids:
                raise BudgetError(f"reservation {res_id!r} is already confirmed")
            if res.term_cid is not None:
                term_pair = (res.key, res.term_cid)
                if term_pair in seen_terms or term_pair in self.confirmed_term_cids:
                    raise BudgetError(f"term_cid {res.term_cid!r} is already funded for {res.key}")
                seen_terms.add(term_pair)
            seen_res.add(res_id)

    @classmethod
    def empty(cls) -> BudgetLedger:
        """Return an empty budget ledger."""
        return cls()


def _require_non_negative_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise BudgetError(f"{name} must be a non-negative integer")
    return value


def spent_for(ledger: BudgetLedger, key: BudgetKey) -> int:
    """Return total confirmed (spent) integer micro-units for ``key``."""
    for entry_key, amount in ledger.spent:
        if entry_key == key:
            return amount
    return 0


def in_flight_for(ledger: BudgetLedger, key: BudgetKey) -> int:
    """Return total active in-flight reserved integer micro-units for ``key``."""
    return sum(res.amount for _, res in ledger.reservations if res.key == key)


def remaining_for(ledger: BudgetLedger, key: BudgetKey, limit: int) -> int:
    """Return ``limit - spent - in_flight`` for ``key`` (may be negative if limit narrowed)."""
    _require_non_negative_int(limit, "limit")
    return limit - spent_for(ledger, key) - in_flight_for(ledger, key)


def is_term_funded(ledger: BudgetLedger, key: BudgetKey, term_cid: str) -> bool:
    """Return True when ``term_cid`` already has an in-flight or confirmed reservation for ``key``."""
    if (key, term_cid) in ledger.confirmed_term_cids:
        return True
    return any(res.key == key and res.term_cid == term_cid for _, res in ledger.reservations)


def summary_for(ledger: BudgetLedger, key: BudgetKey, limit: int) -> BudgetSummary:
    """Return a full ``BudgetSummary`` for ``key`` under ``limit``."""
    _require_non_negative_int(limit, "limit")
    spent = spent_for(ledger, key)
    in_flight = in_flight_for(ledger, key)
    return BudgetSummary(
        key=key,
        limit=limit,
        spent=spent,
        in_flight=in_flight,
        remaining=limit - spent - in_flight,
    )


def reserve(
    ledger: BudgetLedger,
    reservation: BudgetReservation,
    limit: int,
) -> BudgetLedger:
    """Record a new in-flight reservation if it fits within ``limit``.

    Raises ``BudgetError`` on duplicate or already-confirmed reservation ids or
    if ``reservation.term_cid`` is already funded for ``reservation.key``.
    Raises ``DecisionError(Decision.DENY, (ReasonCode.BUDGET_EXCEEDED,))`` when
    ``reservation.amount`` exceeds ``remaining_for(ledger, reservation.key, limit)``.
    """
    _require_non_negative_int(limit, "limit")
    res_map = dict(ledger.reservations)
    if reservation.reservation_id in res_map or reservation.reservation_id in ledger.confirmed_ids:
        raise BudgetError(f"reservation {reservation.reservation_id!r} already exists")
    if reservation.term_cid is not None and is_term_funded(ledger, reservation.key, reservation.term_cid):
        raise BudgetError(f"term_cid {reservation.term_cid!r} is already funded for {reservation.key}")
    rem = remaining_for(ledger, reservation.key, limit)
    if reservation.amount > rem:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.BUDGET_EXCEEDED,),
            f"requested {reservation.amount} exceeds remaining budget {rem}",
        )
    res_map[reservation.reservation_id] = reservation
    return BudgetLedger(
        spent=ledger.spent,
        reservations=tuple(sorted(res_map.items(), key=lambda pair: pair[0])),
        confirmed_ids=ledger.confirmed_ids,
        confirmed_term_cids=ledger.confirmed_term_cids,
    )


def confirm(
    ledger: BudgetLedger,
    reservation_id: str,
    *,
    settled_amount: int | None = None,
) -> BudgetLedger:
    """Move an in-flight reservation into permanent ``spent`` capacity.

    If ``settled_amount`` is supplied, it must lie in ``[0, reservation.amount]``.
    ``spent`` only ever increases and is never reset.
    """
    res_map = dict(ledger.reservations)
    reservation = res_map.pop(reservation_id, None)
    if reservation is None:
        raise BudgetError(f"unknown or already-confirmed reservation {reservation_id!r}")

    final_amount = reservation.amount if settled_amount is None else settled_amount
    _require_non_negative_int(final_amount, "settled_amount")
    if final_amount > reservation.amount:
        raise BudgetError(
            f"settled_amount {final_amount} exceeds reserved amount {reservation.amount}"
        )

    spent_map = dict(ledger.spent)
    spent_map[reservation.key] = spent_map.get(reservation.key, 0) + final_amount
    sorted_spent = tuple(
        sorted(
            spent_map.items(),
            key=lambda pair: (pair[0].principal_id, pair[0].budget_authority_id, pair[0].asset_id),
        )
    )
    confirmed_terms = ledger.confirmed_term_cids
    if reservation.term_cid is not None:
        confirmed_terms = confirmed_terms | {(reservation.key, reservation.term_cid)}
    return BudgetLedger(
        spent=sorted_spent,
        reservations=tuple(sorted(res_map.items(), key=lambda pair: pair[0])),
        confirmed_ids=ledger.confirmed_ids | {reservation_id},
        confirmed_term_cids=confirmed_terms,
    )


def release(ledger: BudgetLedger, reservation_id: str) -> BudgetLedger:
    """Release an unconfirmed in-flight reservation without altering ``spent``.

    Confirmed reservations cannot be released: spent budget is never reset.
    """
    if reservation_id in ledger.confirmed_ids:
        raise BudgetError(f"cannot release confirmed reservation {reservation_id!r}; budget is never reset")
    res_map = dict(ledger.reservations)
    if reservation_id not in res_map:
        raise BudgetError(f"unknown reservation {reservation_id!r}")
    del res_map[reservation_id]
    return BudgetLedger(
        spent=ledger.spent,
        reservations=tuple(sorted(res_map.items(), key=lambda pair: pair[0])),
        confirmed_ids=ledger.confirmed_ids,
        confirmed_term_cids=ledger.confirmed_term_cids,
    )

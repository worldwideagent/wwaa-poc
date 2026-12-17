"""Independent integer summaries of the journal rows rendered by the inspector."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import parse_amount


@dataclass(frozen=True, slots=True)
class AccountSummary:
    """One T-account accumulated from displayed CREDIT and DEBIT postings."""

    account_ref: str
    asset_id: str
    exponent: int
    credit: int
    debit: int

    @property
    def balance(self) -> int:
        """Return credits less debits in exact integer micro-units."""
        return self.credit - self.debit


@dataclass(frozen=True, slots=True)
class JournalSummary:
    """T-accounts and per-asset balance badges computed in this process."""

    accounts: tuple[AccountSummary, ...]
    asset_totals: tuple[tuple[str, int, int, int], ...]

    @property
    def sum_zero(self) -> bool:
        """True only when every displayed asset and exponent balances."""
        return all(credit == debit for _, _, credit, debit in self.asset_totals)


def _mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", by_alias=True)
    raise TypeError("journal values must be mappings or contract models")


def summarize_journal(entries: Iterable[Any]) -> JournalSummary:
    """Recompute account and asset totals without trusting an upstream badge."""
    accounts: dict[tuple[str, str, int], list[int]] = {}
    assets: dict[tuple[str, int], list[int]] = {}
    for raw_entry in entries:
        entry = _mapping(raw_entry)
        transaction = _mapping(entry["transaction"])
        for raw_posting in transaction["postings"]:
            posting = _mapping(raw_posting)
            account_key = (
                str(posting["account_ref"]),
                str(posting["asset_id"]),
                int(posting["exponent"]),
            )
            asset_key = (account_key[1], account_key[2])
            amount = parse_amount(str(posting["amount"]))
            direction = posting["direction"]
            if direction not in {"CREDIT", "DEBIT"}:
                raise ValueError("unknown posting direction")
            slot = 0 if direction == "CREDIT" else 1
            account_totals = accounts.setdefault(account_key, [0, 0])
            asset_totals = assets.setdefault(asset_key, [0, 0])
            account_totals[slot] += amount
            asset_totals[slot] += amount
    account_rows = tuple(
        AccountSummary(account, asset, exponent, totals[0], totals[1])
        for (account, asset, exponent), totals in sorted(accounts.items())
    )
    asset_rows = tuple(
        (asset, exponent, totals[0], totals[1])
        for (asset, exponent), totals in sorted(assets.items())
    )
    return JournalSummary(accounts=account_rows, asset_totals=asset_rows)


def format_amount(value: int, exponent: int) -> str:
    """Format an exact signed integer amount using the asset's decimal exponent."""
    sign = "-" if value < 0 else ""
    digits = str(abs(value)).rjust(exponent + 1, "0")
    if exponent == 0:
        return f"{sign}{digits}"
    return f"{sign}{digits[:-exponent]}.{digits[-exponent:]}"


def matching_transactions(entries: Iterable[Any], utilization_event_id: str) -> list[dict[str, Any]]:
    """Select rows whose frozen idempotency key or transaction id names the event."""
    matches: list[dict[str, Any]] = []
    for raw_entry in entries:
        entry = dict(_mapping(raw_entry))
        transaction = dict(_mapping(entry["transaction"]))
        if utilization_event_id in {transaction["idem_key"], transaction["tx_id"]}:
            entry["transaction"] = transaction
            matches.append(entry)
    return matches

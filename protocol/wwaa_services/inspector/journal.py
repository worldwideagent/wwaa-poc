"""Independent integer summaries and bounded display helpers for journal rows."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from wwaa_core.canonical import parse_amount, parse_index

JOURNAL_PAGE_SIZE = 100
JOURNAL_SCAN_MAX_PAGES = 20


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


@dataclass(frozen=True, slots=True)
class ClockAdvanceRun:
    """One collapsed contiguous run of zero-posting CLOCK_ADVANCE rows."""

    count: int
    start_epoch: int
    end_epoch: int
    first_seq: str
    last_seq: str
    checkpoint_seqs: tuple[str, ...]
    principal_id: str
    kind: Literal["clock_advance"] = "clock_advance"

    @property
    def label(self) -> str:
        """Return the concise epoch-span summary for the collapsed run."""
        return f"+{self.count} h, epochs {self.start_epoch}\u2192{self.end_epoch}"


@dataclass(frozen=True, slots=True)
class JournalTxItem:
    """One non-collapsed journal transaction row prepared for template rendering."""

    entry: dict[str, Any]
    kind: Literal["transaction"] = "transaction"


JournalDisplayItem = JournalTxItem | ClockAdvanceRun


@dataclass(frozen=True, slots=True)
class JournalScanResult:
    """Bounded forward scan over the sequencer's paged journal endpoint."""

    entries: tuple[dict[str, Any], ...]
    truncated: bool
    pages_scanned: int
    max_checkpoint_seq: int | None


def _mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", by_alias=True)
    raise TypeError("journal values must be mappings or contract models")


def normalize_entry(raw_entry: Any) -> dict[str, Any]:
    """Convert one contract model or mapping into a plain dict for inspection."""
    entry = dict(_mapping(raw_entry))
    entry["transaction"] = dict(_mapping(entry["transaction"]))
    return entry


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
        entry = normalize_entry(raw_entry)
        transaction = entry["transaction"]
        if utilization_event_id in {transaction["idem_key"], transaction["tx_id"]}:
            matches.append(entry)
    return matches


def _collapse_clock_run(run: list[dict[str, Any]]) -> ClockAdvanceRun:
    epochs = [parse_index(str(item["recorded_epoch"])) for item in run]
    checkpoint_seqs = tuple(
        dict.fromkeys(
            str(item["checkpoint_seq"])
            for item in run
            if item.get("checkpoint_seq") is not None
        )
    )
    principals = list(dict.fromkeys(str(item["transaction"]["principal_id"]) for item in run))
    return ClockAdvanceRun(
        count=len(run),
        start_epoch=min(epochs),
        end_epoch=max(epochs) + 1,
        first_seq=str(run[0]["seq"]),
        last_seq=str(run[-1]["seq"]),
        checkpoint_seqs=checkpoint_seqs,
        principal_id=", ".join(principals),
    )


def collapse_clock_advances(
    entries: Iterable[Any],
    *,
    newest_first: bool = False,
) -> tuple[JournalDisplayItem, ...]:
    """Group consecutive CLOCK_ADVANCE rows into summary cards, optionally newest-first."""
    items: list[JournalDisplayItem] = []
    clock_run: list[dict[str, Any]] = []

    def flush_clock() -> None:
        if clock_run:
            items.append(_collapse_clock_run(clock_run))
            clock_run.clear()

    for raw_entry in entries:
        entry = normalize_entry(raw_entry)
        if entry["transaction"].get("op") == "CLOCK_ADVANCE":
            clock_run.append(entry)
        else:
            flush_clock()
            items.append(JournalTxItem(entry=entry))
    flush_clock()
    if newest_first:
        items.reverse()
    return tuple(items)


def op_counts_by_checkpoint(entries: Iterable[Any]) -> dict[int, tuple[tuple[str, int], ...]]:
    """Count journal operations per checkpoint sequence in first-appearance op order."""
    counts: dict[int, dict[str, int]] = {}
    for raw_entry in entries:
        entry = _mapping(raw_entry)
        checkpoint_seq = entry.get("checkpoint_seq")
        if checkpoint_seq is None:
            continue
        seq_num = parse_index(str(checkpoint_seq))
        op_name = str(_mapping(entry["transaction"])["op"])
        bucket = counts.setdefault(seq_num, {})
        bucket[op_name] = bucket.get(op_name, 0) + 1
    return {seq_num: tuple(bucket.items()) for seq_num, bucket in counts.items()}


def scan_journal(
    fetch_page: Callable[[str | None], Any],
    *,
    max_pages: int = JOURNAL_SCAN_MAX_PAGES,
    target_checkpoint_seq: int | None = None,
) -> JournalScanResult:
    """Scan at most ``max_pages`` journal pages, stopping early past ``target_checkpoint_seq``."""
    after_seq: str | None = None
    collected: list[dict[str, Any]] = []
    max_checkpoint_seq: int | None = None
    pages_scanned = 0

    for _ in range(max_pages):
        page = fetch_page(after_seq)
        pages_scanned += 1
        passed_target = False
        for raw_entry in page.entries:
            entry = normalize_entry(raw_entry)
            cseq_raw = entry.get("checkpoint_seq")
            cseq = None if cseq_raw is None else parse_index(str(cseq_raw))
            if cseq is not None and (max_checkpoint_seq is None or cseq > max_checkpoint_seq):
                max_checkpoint_seq = cseq
            if target_checkpoint_seq is not None:
                if cseq is None:
                    continue
                if cseq > target_checkpoint_seq:
                    passed_target = True
                    break
                if cseq == target_checkpoint_seq:
                    collected.append(entry)
            else:
                collected.append(entry)
        if passed_target:
            return JournalScanResult(
                entries=tuple(collected),
                truncated=False,
                pages_scanned=pages_scanned,
                max_checkpoint_seq=max_checkpoint_seq,
            )
        if not page.has_more or page.next_after_seq is None:
            return JournalScanResult(
                entries=tuple(collected),
                truncated=False,
                pages_scanned=pages_scanned,
                max_checkpoint_seq=max_checkpoint_seq,
            )
        if page.next_after_seq == after_seq:
            return JournalScanResult(
                entries=tuple(collected),
                truncated=True,
                pages_scanned=pages_scanned,
                max_checkpoint_seq=max_checkpoint_seq,
            )
        after_seq = page.next_after_seq

    return JournalScanResult(
        entries=tuple(collected),
        truncated=True,
        pages_scanned=pages_scanned,
        max_checkpoint_seq=max_checkpoint_seq,
    )

"""Block transaction cards, collapsed clock runs, journal filtering, and blocks list summaries."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from conftest import D1, D2, FakeNode, GenesisPair, KeyMaterial, _journal_transactions, _operation, read_hold
from fastapi.testclient import TestClient
from wwaa_core.canonical import format_amount, format_index, parse_index
from wwaa_core.crypto_pq.secret import sign
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import digest, digest_text
from wwaa_core.mandates import make_key_record
from wwaa_core.types import record_digest
from wwaa_ledger.checkpoint import (
    DEFAULT_COMPARTMENTS,
    FinalizedCheckpoint,
    build_checkpoint,
    finalize_checkpoint,
)
from wwaa_ledger.journal import Journal
from wwaa_ledger.quorum import SigningProfile, create_validator_vote, key_id_for
from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp
from wwaa_services.inspector import VerificationAnchors, create_app
from wwaa_services.ledger_node.contract import (
    FinalizedCheckpointView,
    JournalEntryView,
    LedgerClientError,
    LedgerHoldResponse,
    LedgerJournalPageResponse,
    SequencerHealthResponse,
)

_SCAN_BOUND_MAX_PAGES = 20


def _clock_operation(src_epoch: int) -> tuple[dict[str, Any], dict[str, Any]]:
    dst_epoch = src_epoch + 1
    payload = {
        "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE]}/1",
        "from_epoch": format_index(src_epoch),
        "to_epoch": format_index(dst_epoch),
    }
    tx_id = f"tx-clock-{src_epoch}-{dst_epoch}"
    transaction = {
        "schema": "wwaa-poc/ledger.transaction/1",
        "tx_id": tx_id,
        "op": LedgerOp.CLOCK_ADVANCE.value,
        "idem_key": tx_id,
        "principal_id": "ledger-sequencer",
        "payload_digest": digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE], payload)),
        "reversal_of": None,
        "decision_ref": None,
        "postings": [],
    }
    return transaction, payload


@dataclass(frozen=True, slots=True)
class RecordedTimeline:
    anchors: VerificationAnchors
    blocks: tuple[FinalizedCheckpoint, ...]
    entries: tuple[JournalEntryView, ...]
    holds: dict[str, LedgerHoldResponse]


class TimelineLedger:
    """Recorded sequencer substitute with multi-block journal entries and call counting."""

    def __init__(self, timeline: RecordedTimeline, *, page_limit_cap: int = 200) -> None:
        self.timeline = timeline
        self.page_limit_cap = page_limit_cap
        self.journal_calls: list[dict[str, Any]] = []

    def get_healthz(self) -> SequencerHealthResponse:
        latest = self.timeline.blocks[-1]
        return SequencerHealthResponse(
            status="ok",
            issuer="ledger-sequencer",
            current_epoch=latest.body["epoch"],
            latest_checkpoint_seq=latest.body["sequence"],
            latest_checkpoint_digest=latest.body_digest,
            validator_set_digest=latest.body["validator_set_digest"],
            threshold=latest.body["threshold"],
        )

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        return FinalizedCheckpointView.model_validate(self.timeline.blocks[-1].to_dict())

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        for block in self.timeline.blocks:
            if block.body["sequence"] == seq:
                return FinalizedCheckpointView.model_validate(block.to_dict())
        raise LedgerClientError(status_code=404, code="NOT_FOUND", detail="missing checkpoint")

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        return self.timeline.holds[hold_id]

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        self.journal_calls.append({"after_seq": after_seq, "limit": limit, "op": op})
        effective_limit = min(limit, self.page_limit_cap)
        start = 0 if after_seq is None else parse_index(after_seq) + 1
        entries = [entry for entry in self.timeline.entries if parse_index(entry.seq) >= start]
        if op is not None:
            entries = [entry for entry in entries if entry.transaction["op"] == op.value]
        selected = entries[:effective_limit]
        has_more = len(entries) > effective_limit
        next_after = selected[-1].seq if has_more and selected else None
        return LedgerJournalPageResponse(
            entries=selected,
            next_after_seq=next_after,
            has_more=has_more,
            sum_zero_verified=True,
        )


class EndlessJournalLedger(TimelineLedger):
    """Ledger whose journal always reports more pages to verify scan bounds."""

    def __init__(self, timeline: RecordedTimeline, *, total_pages: int = 50) -> None:
        super().__init__(timeline)
        self.total_pages = total_pages
        self._base_tx = timeline.entries[0].transaction

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        self.journal_calls.append({"after_seq": after_seq, "limit": limit, "op": op})
        page_index = 0 if after_seq is None else (parse_index(after_seq) // limit) + 1
        base_seq = page_index * limit
        # Keep every synthetic page on checkpoint 0 so early stop on checkpoint_seq > 5
        # cannot hide an unbounded scan bug.
        rows = [
            JournalEntryView(
                seq=str(base_seq + offset),
                checkpoint_seq="0",
                recorded_epoch="0",
                transaction=self._base_tx,
            )
            for offset in range(limit)
        ]
        has_more = (page_index + 1) < self.total_pages
        return LedgerJournalPageResponse(
            entries=rows,
            next_after_seq=rows[-1].seq if has_more else None,
            has_more=has_more,
            sum_zero_verified=True,
        )


@pytest.fixture(scope="module")
def recorded_timeline(
    key_material: KeyMaterial,
    genesis_pair: GenesisPair,
) -> RecordedTimeline:
    """Build a real 6-block timeline: seed, HOLD_OPEN x2, +72h, HOLD_SETTLE, +24h, HOLD_RELEASE."""
    connection = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA_SQL)
    book = Journal(connection)
    try:
        block_ranges: list[tuple[int, int, int]] = []  # (start_idx, end_idx, epoch)

        def record_block(ops: list[tuple[tuple[dict[str, Any], dict[str, Any]], dict[str, Any] | None]]) -> None:
            start = book.transaction_count()
            for (tx, payload), supplement in ops:
                book.apply(tx, payload, supplement)
            end = book.transaction_count()
            block_ranges.append((start, end, book.clock()))

        # Block 0: seed funding and provider bond at epoch 0
        record_block(
            [
                (
                    _operation(
                        "tx-seed-fund",
                        LedgerOp.ISSUE_FIXTURE,
                        "seed-fund-1",
                        {"beneficiary_account": "spendable:acct-a", "amount": "1000000000"},
                    ),
                    None,
                ),
                (
                    _operation(
                        "tx-seed-bond",
                        LedgerOp.BOND_POST,
                        "seed-bond-1",
                        {
                            "bond_terms_digest": D1,
                            "payer_account": "spendable:acct-a",
                            "bond_account": "bond_free:cover-a",
                            "amount": "20000000",
                        },
                    ),
                    {"claimant_account": "spendable:payee-a"},
                ),
            ]
        )

        # Block 1: two HOLD_OPEN rows at epoch 0
        record_block(
            [
                (
                    _operation(
                        "tx-hold-open-1",
                        LedgerOp.HOLD_OPEN,
                        "hold-open-primary",
                        {
                            "hold_id": "hold-primary",
                            "term_cid": D1,
                            "dispatch_digest": D2,
                            "payer_account": "spendable:acct-a",
                            "hold_account": "hold:hold-primary",
                            "amount": "300000000",
                            "max_hold_epochs": "72",
                        },
                    ),
                    {"bond_account": "bond_free:cover-a", "default_action": "settle"},
                ),
                (
                    _operation(
                        "tx-hold-open-2",
                        LedgerOp.HOLD_OPEN,
                        "hold-open-secondary",
                        {
                            "hold_id": "hold-secondary",
                            "term_cid": D1,
                            "dispatch_digest": D2,
                            "payer_account": "spendable:acct-a",
                            "hold_account": "hold:hold-secondary",
                            "amount": "200000000",
                            "max_hold_epochs": "96",
                        },
                    ),
                    {"bond_account": "bond_free:cover-a", "default_action": "release"},
                ),
            ]
        )

        # Block 2: 72 CLOCK_ADVANCE rows (epochs 0 -> 72)
        record_block([(_clock_operation(epoch), None) for epoch in range(0, 72)])

        # Block 3: HOLD_SETTLE for primary hold at epoch 72
        primary_row = book.hold("hold-primary")
        assert primary_row is not None
        settle_tx, settle_payload = _operation(
            "tx-hold-settle-1",
            LedgerOp.HOLD_SETTLE,
            "settle-primary",
            {
                "hold_id": "hold-primary",
                "hold_account": "hold:hold-primary",
                "payee_account": "spendable:payee-a",
                "amount": "300000000",
                "basis_digest": D2,
            },
        )
        settle_tx["principal_id"] = "acct-payee"
        record_block([((settle_tx, settle_payload), None)])

        # Block 4: 24 CLOCK_ADVANCE rows (epochs 72 -> 96)
        record_block([(_clock_operation(epoch), None) for epoch in range(72, 96)])

        # Block 5: HOLD_RELEASE for secondary hold at epoch 96
        secondary_row = book.hold("hold-secondary")
        assert secondary_row is not None
        release_tx, release_payload = _operation(
            "tx-hold-release-1",
            LedgerOp.HOLD_RELEASE,
            "release-secondary",
            {
                "hold_id": "hold-secondary",
                "hold_account": "hold:hold-secondary",
                "payer_account": "spendable:acct-a",
                "amount": format_amount(value_at(Account(secondary_row.booked, secondary_row.ref_epoch), 96)),
                "basis_digest": D2,
            },
        )
        release_tx["principal_id"] = "acct-payee"
        record_block([((release_tx, release_payload), None)])

        book.verify()
        operations = book.operations()
        wire_txs = _journal_transactions(book)
        holds = {hold_id: read_hold(book, hold_id) for hold_id in ("hold-primary", "hold-secondary")}
    finally:
        book.close()

    anchors = VerificationAnchors.from_genesis(genesis_pair.test)
    profile = SigningProfile.TEST_128F
    keypairs = key_material.validator_keypairs[profile]

    blocks: list[FinalizedCheckpoint] = []
    entries: list[JournalEntryView] = []
    previous_digest: str | None = None
    prior_events: list[dict[str, Any]] = []
    for height, (start, end, epoch) in enumerate(block_ranges):
        batch = wire_txs[start:end]
        substate = {
            label: digest_text(digest("wwaa-poc/v1/test.substate", f"{label}:{height}".encode()))
            for label in DEFAULT_COMPARTMENTS
        }
        proposed = build_checkpoint(
            height=height,
            previous_checkpoint_digest=previous_digest,
            block_transactions=batch,
            prior_events=prior_events,
            substate_roots=substate,
            validator_set=anchors.validator_set,
            epoch=epoch,
            issued_at=100 + height,
        )
        votes = [
            create_validator_vote(
                proposed.body,
                key_record=anchors.key_records[
                    key_id_for(make_key_record(profile.suite_id, keypair.public_key))
                ],
                sign_fn=lambda suite, message, pair=keypair: sign(suite, pair.secret_key, message),
                validator_id=validator_id,
                execution_domain_digest=anchors.execution_domain_digest,
                signing_profile=profile,
            )
            for validator_id, keypair in sorted(keypairs.items())[:2]
        ]
        finalized = finalize_checkpoint(
            proposed,
            votes,
            validator_set=anchors.validator_set,
            key_records=anchors.key_records,
            signing_profile=profile,
            expected_execution_domain_digest=anchors.execution_domain_digest,
        )
        blocks.append(finalized)
        previous_digest = finalized.body_digest
        prior_events.extend(batch)
        for index in range(start, end):
            entries.append(
                JournalEntryView(
                    seq=str(index),
                    checkpoint_seq=str(height),
                    recorded_epoch=str(operations[index].ledger_epoch),
                    transaction=wire_txs[index],
                )
            )
    assert len(entries) == 102
    return RecordedTimeline(anchors=anchors, blocks=tuple(blocks), entries=tuple(entries), holds=holds)


@pytest.fixture
def timeline_ledger(recorded_timeline: RecordedTimeline) -> TimelineLedger:
    return TimelineLedger(recorded_timeline)


@pytest.fixture
def timeline_client(
    recorded_timeline: RecordedTimeline,
    timeline_ledger: TimelineLedger,
) -> Iterator[TestClient]:
    app = create_app(
        timeline_ledger,
        {"node-a": FakeNode()},
        anchors=recorded_timeline.anchors,
    )
    with TestClient(app) as client:
        yield client


@pytest.mark.unit
def test_release_block_page_lists_hold_release_and_tx_root_note(
    timeline_client: TestClient,
    recorded_timeline: RecordedTimeline,
) -> None:
    response = timeline_client.get("/blocks/5")
    assert response.status_code == 200
    text = response.text
    assert "VERIFIED" in text
    assert "Check an altered copy (one byte of the body changed)" in text
    assert "HOLD_RELEASE" in text
    assert "acct-payee" in text
    assert "hold:hold-secondary" in text
    assert "spendable:acct-a" in text
    assert "HOLD_OPEN" not in text
    assert "HOLD_SETTLE" not in text
    assert "tx_root" in text
    assert "transaction root" in text.lower()
    assert recorded_timeline.blocks[5].tx_root in text


@pytest.mark.unit
def test_clock_advance_blocks_collapse_into_one_summary_card(timeline_client: TestClient) -> None:
    block_4 = timeline_client.get("/blocks/4")
    assert block_4.status_code == 200
    assert "+24 h, epochs 72\u219296" in block_4.text
    assert "tx-clock-72-73" not in block_4.text
    assert len(re.findall(r"CLOCK_ADVANCE", block_4.text)) == 1

    block_2 = timeline_client.get("/blocks/2")
    assert block_2.status_code == 200
    assert "+72 h, epochs 0\u219272" in block_2.text
    assert "tx-clock-0-1" not in block_2.text
    assert len(re.findall(r"CLOCK_ADVANCE", block_2.text)) == 1


@pytest.mark.unit
def test_journal_page_one_newest_first_shows_release_and_collapses_clock_runs(
    timeline_client: TestClient,
) -> None:
    for path in ("/ledger/journal", "/ledger/journal?order=newest"):
        response = timeline_client.get(path)
        assert response.status_code == 200
        text = response.text
        assert "SUM TO ZERO · PASS" in text
        assert "HOLD_RELEASE" in text
        assert "tx-hold-release-1" in text
        assert "+24 h, epochs 72\u219296" in text
        assert "+72 h, epochs 0\u219272" in text
        assert "tx-clock-0-1" not in text
        assert "tx-clock-72-73" not in text
        # Newest-first order: release appears before settle, which appears before open.
        assert text.index("tx-hold-release-1") < text.index("tx-hold-settle-1")
        assert text.index("tx-hold-settle-1") < text.index("tx-hold-open-1")
        # Every checkpoint reference links to /blocks/N.
        assert 'href="/blocks/5"' in text
        assert 'href="/blocks/4"' in text
        assert 'href="/blocks/3"' in text
        assert 'href="/blocks/2"' in text
        assert 'href="/blocks/1"' in text


@pytest.mark.unit
def test_journal_op_filter_and_oldest_order(timeline_client: TestClient) -> None:
    release_only = timeline_client.get("/ledger/journal?op=HOLD_RELEASE")
    assert release_only.status_code == 200
    assert "tx-hold-release-1" in release_only.text
    assert 'href="/blocks/5"' in release_only.text
    assert "tx-hold-settle-1" not in release_only.text
    assert "tx-hold-open-1" not in release_only.text

    settle_only = timeline_client.get("/ledger/journal?op=HOLD_SETTLE")
    assert settle_only.status_code == 200
    assert "tx-hold-settle-1" in settle_only.text
    assert 'href="/blocks/3"' in settle_only.text
    assert "tx-hold-release-1" not in settle_only.text

    open_only = timeline_client.get("/ledger/journal?op=HOLD_OPEN")
    assert open_only.status_code == 200
    assert "tx-hold-open-1" in open_only.text
    assert "tx-hold-open-2" in open_only.text
    assert 'href="/blocks/1"' in open_only.text
    assert "tx-hold-release-1" not in open_only.text

    oldest = timeline_client.get("/ledger/journal?order=oldest")
    assert oldest.status_code == 200
    assert oldest.text.index("tx-hold-open-1") < oldest.text.index("tx-hold-settle-1")
    assert "Next rows" in oldest.text

    invalid = timeline_client.get("/ledger/journal?op=NOT_A_REAL_OP")
    assert invalid.status_code == 422
    assert invalid.headers["content-type"].startswith("application/problem+json")


@pytest.mark.unit
def test_blocks_list_shows_epoch_op_counts_and_latest_marker(timeline_client: TestClient) -> None:
    response = timeline_client.get("/blocks")
    assert response.status_code == 200
    text = response.text
    assert "HOLD_OPEN \u00d72" in text
    assert "CLOCK_ADVANCE \u00d772" in text
    assert "HOLD_SETTLE \u00d71" in text
    assert "CLOCK_ADVANCE \u00d724" in text
    assert "HOLD_RELEASE \u00d71" in text
    assert ">latest<" in text
    assert text.count(">latest<") == 1
    # Block 5 (epoch 96, HOLD_RELEASE x1) is marked latest and appears before block 0.
    assert text.index('href="/blocks/5"') < text.index('href="/blocks/0"')
    assert ">96<" in text
    assert ">72<" in text


@pytest.mark.unit
def test_journal_scan_stays_within_bound(recorded_timeline: RecordedTimeline) -> None:
    endless = EndlessJournalLedger(recorded_timeline, total_pages=50)
    app = create_app(endless, {"node-a": FakeNode()}, anchors=recorded_timeline.anchors)
    with TestClient(app) as client:
        for path in ("/blocks/5", "/blocks", "/ledger/journal?order=newest"):
            endless.journal_calls.clear()
            response = client.get(path)
            assert response.status_code == 200, path
            assert 1 <= len(endless.journal_calls) <= _SCAN_BOUND_MAX_PAGES, (
                path,
                len(endless.journal_calls),
            )
            assert "scan bound reached" in response.text.lower(), path
            if path == "/blocks/5":
                assert "VERIFIED" in response.text


@pytest.mark.unit
def test_earlier_block_stops_scan_early_and_shows_both_hold_opens(
    timeline_client: TestClient,
    timeline_ledger: TimelineLedger,
) -> None:
    timeline_ledger.journal_calls.clear()
    response = timeline_client.get("/blocks/1")
    assert response.status_code == 200
    assert len(timeline_ledger.journal_calls) == 1
    assert "tx-hold-open-1" in response.text
    assert "tx-hold-open-2" in response.text
    assert "hold:hold-primary" in response.text
    assert "hold:hold-secondary" in response.text
    assert "HOLD_RELEASE" not in response.text


@pytest.mark.unit
def test_runner_beat5_strings_preserved(timeline_client: TestClient) -> None:
    home = timeline_client.get("/")
    assert home.status_code == 200
    assert "Latest finalized checkpoint" in home.text
    assert "Inspect block" in home.text

    block = timeline_client.get("/blocks/5")
    assert block.status_code == 200
    assert "VERIFIED" in block.text
    assert "Check an altered copy (one byte of the body changed)" in block.text

    tampered = timeline_client.get("/blocks/5/verify?tampered=true&mode=body")
    assert tampered.status_code == 200
    assert "FAIL · at least one named check failed" in tampered.text

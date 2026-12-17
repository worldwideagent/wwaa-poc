"""Session-scoped real checkpoint signatures and contract-backed inspector fakes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from wwaa_core.canonical import dumps, format_hex, parse_index
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair, sign
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import Decision, Stage
from wwaa_core.types import example_for, validate
from wwaa_ledger.checkpoint import (
    DEFAULT_COMPARTMENTS,
    FinalizedCheckpoint,
    build_checkpoint,
    finalize_checkpoint,
)
from wwaa_ledger.quorum import SigningProfile, build_validator_set, create_validator_vote, key_id_for
from wwaa_services.agent_node.mesh_contract import (
    DemoHookLogEntry,
    InspectEffectsResponse,
    InspectFlowEntry,
    InspectFlowResponse,
    InspectHooksResponse,
    InspectImportResponse,
    InspectSpineEntry,
    InspectSpineResponse,
)
from wwaa_services.inspector import VerificationAnchors, create_app
from wwaa_services.ledger_node.contract import (
    FinalizedCheckpointView,
    JournalEntryView,
    LedgerClientError,
    LedgerJournalPageResponse,
    SequencerHealthResponse,
)

HOSTILE_TEXT = "<script>window.__application_text_executed = true</script><img src=x onerror=alert(1)>"
EVENT_ID = "utilization-event-2"
D1 = digest_text(digest("wwaa-poc/v1/test.inspector", b"d1"))
D2 = digest_text(digest("wwaa-poc/v1/test.inspector", b"d2"))
DOMAIN = digest_text(digest("wwaa-poc/v1/domain.test", b"inspector-test-domain"))


def _posting(
    ordinal: int,
    account_ref: str,
    direction: str,
    amount: int,
) -> dict[str, Any]:
    return {
        "schema": "wwaa-poc/ledger.posting/1",
        "ordinal": str(ordinal),
        "account_ref": account_ref,
        "asset_id": "knc:fixture:wwaa-poc",
        "exponent": 6,
        "direction": direction,
        "amount": str(amount),
    }


def _transaction(tx_id: str, op: str, idem_key: str, postings: list[dict[str, Any]]) -> dict[str, Any]:
    return validate(
        "ledger.transaction",
        {
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": tx_id,
            "op": op,
            "idem_key": idem_key,
            "principal_id": "acct-a",
            "payload_digest": digest_text(
                digest("wwaa-poc/v1/test.payload", f"payload:{tx_id}".encode())
            ),
            "reversal_of": None,
            "decision_ref": None,
            "postings": postings,
        },
    )


def _transactions() -> list[dict[str, Any]]:
    issue = _transaction(
        "tx-1",
        "ISSUE_FIXTURE",
        "fixture-1",
        [
            _posting(0, "issuer", "DEBIT", 10_000_000),
            _posting(1, "spendable:acct-a", "CREDIT", 10_000_000),
        ],
    )
    split = _transaction(
        "tx-2",
        "HOLD_SETTLE",
        EVENT_ID,
        [
            _posting(0, "hold:acct-a", "DEBIT", 10_000_000),
            _posting(1, "spendable:publisher", "CREDIT", 7_000_000),
            _posting(2, "spendable:pool-a", "CREDIT", 1_680_000),
            _posting(3, "spendable:pool-b", "CREDIT", 1_120_000),
            _posting(4, "commons:reserve", "CREDIT", 200_000),
        ],
    )
    return [issue, split]


@dataclass(frozen=True, slots=True)
class ProtocolState:
    anchors: VerificationAnchors
    blocks: tuple[FinalizedCheckpoint, FinalizedCheckpoint]
    entries: tuple[JournalEntryView, JournalEntryView]


def _validator(index: int) -> tuple[KeyPair, dict[str, Any], str]:
    keypair = generate_sig_keypair(SigningProfile.TEST_128F.suite_id)
    record = validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": SigningProfile.TEST_128F.suite_id,
            "public_key": format_hex(keypair.public_key),
        },
    )
    return keypair, record, f"validator-{index}"


@pytest.fixture(scope="session")
def protocol_state() -> ProtocolState:
    """Create three keys once and sign two real labelled test-profile blocks."""
    identities = [_validator(index) for index in range(1, 4)]
    validator_set = build_validator_set([item[1] for item in identities], threshold=2)
    key_records = {key_id_for(item[1]): item[1] for item in identities}
    anchors = VerificationAnchors(validator_set, key_records, DOMAIN)
    transactions = _transactions()
    blocks: list[FinalizedCheckpoint] = []
    previous_digest: str | None = None
    prior_events: list[dict[str, Any]] = []
    for height, transaction in enumerate(transactions):
        substate = {
            label: digest_text(
                digest("wwaa-poc/v1/test.substate", f"{label}:{height}".encode())
            )
            for label in DEFAULT_COMPARTMENTS
        }
        proposed = build_checkpoint(
            height=height,
            previous_checkpoint_digest=previous_digest,
            block_transactions=[transaction],
            prior_events=prior_events,
            substate_roots=substate,
            validator_set=validator_set,
            epoch=height + 1,
            issued_at=100 + height,
        )
        votes = []
        for keypair, record, validator_id in identities[:2]:
            votes.append(
                create_validator_vote(
                    proposed.body,
                    key_record=record,
                    sign_fn=lambda suite, message, kp=keypair: sign(suite, kp.secret_key, message),
                    validator_id=validator_id,
                    execution_domain_digest=DOMAIN,
                    signing_profile=SigningProfile.TEST_128F,
                )
            )
        finalized = finalize_checkpoint(
            proposed,
            votes,
            validator_set=validator_set,
            key_records=key_records,
            signing_profile=SigningProfile.TEST_128F,
            expected_execution_domain_digest=DOMAIN,
        )
        blocks.append(finalized)
        previous_digest = finalized.body_digest
        prior_events.append(transaction)
    entries = tuple(
        JournalEntryView(
            seq=str(index),
            checkpoint_seq=str(index),
            recorded_epoch=str(index + 1),
            transaction=transaction,
        )
        for index, transaction in enumerate(transactions)
    )
    return ProtocolState(anchors, (blocks[0], blocks[1]), entries)


class FakeLedger:
    """Read-only sequencer substitute backed by the real chain library's records."""

    def __init__(self, state: ProtocolState) -> None:
        self.state = state
        self.journal_override: LedgerJournalPageResponse | None = None

    def get_healthz(self) -> SequencerHealthResponse:
        latest = self.state.blocks[-1]
        return SequencerHealthResponse(
            status="ok",
            issuer="ledger-sequencer",
            current_epoch="2",
            latest_checkpoint_seq=latest.body["sequence"],
            latest_checkpoint_digest=latest.body_digest,
            validator_set_digest=latest.body["validator_set_digest"],
            threshold=latest.body["threshold"],
        )

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        return FinalizedCheckpointView.model_validate(self.state.blocks[-1].to_dict())

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        for block in self.state.blocks:
            if block.body["sequence"] == seq:
                return FinalizedCheckpointView.model_validate(block.to_dict())
        raise LedgerClientError(status_code=404, code="NOT_FOUND", detail="missing checkpoint")

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: Any = None,
    ) -> LedgerJournalPageResponse:
        if self.journal_override is not None:
            return self.journal_override
        start = 0 if after_seq is None else parse_index(after_seq) + 1
        entries = [entry for entry in self.state.entries if parse_index(entry.seq) >= start]
        if op is not None:
            entries = [entry for entry in entries if entry.transaction["op"] == op.value]
        selected = entries[:limit]
        has_more = len(entries) > limit
        next_after = selected[-1].seq if has_more and selected else None
        return LedgerJournalPageResponse(
            entries=selected,
            next_after_seq=next_after,
            has_more=has_more,
            sum_zero_verified=True,
        )

    def state_digest(self) -> str:
        value = {
            "blocks": [block.to_dict() for block in self.state.blocks],
            "entries": [entry.model_dump(mode="json") for entry in self.state.entries],
        }
        return digest_text(digest("wwaa-poc/v1/test.inspector.state", dumps(value)))


class FakeNode:
    """Read-only node substitute returning the frozen inspection response models."""

    def __init__(self) -> None:
        self.flow = InspectFlowResponse(
            node_id="node-a",
            account_id="acct-a",
            watermark="2",
            signer_accept_count="1",
            signer_refuse_count="0",
            entries=[
                InspectFlowEntry(
                    operation_id="op-1",
                    proposal_id="proposal-1",
                    action_kind="PAY_HOLD",
                    decision=Decision.ALLOW,
                    stage=Stage.CONFIRMED,
                    action_intent_digest=D1,
                    term_cid=D2,
                    signer_invoked=True,
                    recorded_epoch="2",
                ),
                InspectFlowEntry(
                    operation_id="op-2",
                    proposal_id="proposal-2",
                    action_kind="AI_TRAINING",
                    decision=Decision.DENY,
                    stage=Stage.DENIED,
                    reason_codes=["ACTION_NOT_IN_MANDATE"],
                    signer_invoked=False,
                    recorded_epoch="2",
                ),
            ],
        )
        self.spine = InspectSpineResponse(
            node_id="node-a",
            account_id="acct-a",
            watermark="2",
            revisions=[
                InspectSpineEntry(
                    revision_digest=D1,
                    object_id="object-1",
                    spine_class="EPISODES",
                    compartment="MESH",
                    purpose="poc:note",
                    author_principal="acct-a",
                    status="CAPTURED",
                    source_label="mesh:unverified",
                    valid_from="1",
                    observed_at="2",
                    recorded_at="2",
                    payload_digest=D2,
                )
            ],
            boms=[example_for("spine.bom")],
        )
        self.effects = InspectEffectsResponse(
            node_id="node-a",
            account_id="acct-a",
            policy_epoch="1",
            watermark="2",
            summary=example_for("active_state.summary"),
            active_mandate_digests=[D1],
        )
        self.hooks = InspectHooksResponse(
            node_id="node-a",
            hooks_enabled=True,
            events=[
                DemoHookLogEntry(
                    seq="1",
                    hook_kind="drop_ack_once",
                    active=True,
                    reason="governed test",
                    recorded_epoch="2",
                )
            ],
        )
        self.import_report = InspectImportResponse(
            bundle_id="bundle-1",
            status="IMPORTED",
            reports_equal=True,
            node_report={"app_terms": {"body": {"text": HOSTILE_TEXT}}},
            verify2_report={"app_terms": {"body": {"text": HOSTILE_TEXT}}},
        )

    def get_inspect_flow(self, *, limit: int = 50) -> InspectFlowResponse:
        return self.flow

    def get_inspect_spine(self, *, spine_class: Any = None, limit: int = 100) -> InspectSpineResponse:
        return self.spine

    def get_inspect_effects(self) -> InspectEffectsResponse:
        return self.effects

    def get_inspect_hooks(self) -> InspectHooksResponse:
        return self.hooks

    def get_inspect_import(self, bundle_id: str) -> InspectImportResponse:
        return self.import_report

    def state_digest(self) -> str:
        value = {
            "flow": self.flow.model_dump(mode="json"),
            "spine": self.spine.model_dump(mode="json"),
            "effects": self.effects.model_dump(mode="json"),
            "hooks": self.hooks.model_dump(mode="json"),
            "import": self.import_report.model_dump(mode="json"),
        }
        return digest_text(digest("wwaa-poc/v1/test.inspector.state", dumps(value)))


@pytest.fixture
def ledger(protocol_state: ProtocolState) -> FakeLedger:
    return FakeLedger(protocol_state)


@pytest.fixture
def node() -> FakeNode:
    return FakeNode()


@pytest.fixture
def client(protocol_state: ProtocolState, ledger: FakeLedger, node: FakeNode) -> TestClient:
    app = create_app(ledger, {"node-a": node}, anchors=protocol_state.anchors)
    with TestClient(app) as test_client:
        yield test_client


PAGE_PATHS = (
    "/",
    "/healthz",
    "/partials/head",
    "/ledger/accounts",
    "/ledger/journal",
    "/blocks",
    "/blocks/0",
    "/blocks/1",
    "/blocks/1/verify",
    "/blocks/1/verify?tampered=true",
    "/flow/node-a",
    "/spine/node-a",
    f"/royalty/{EVENT_ID}",
    "/effects",
    "/imports/bundle-1",
    "/hooks",
    "/static/app.css",
    "/static/icon.svg",
    "/static/vendor/htmx.min.js",
    "/favicon.ico",
)

HTML_PAGE_PATHS = tuple(
    path
    for path in PAGE_PATHS
    if path not in {"/healthz", "/static/app.css", "/static/icon.svg", "/static/vendor/htmx.min.js", "/favicon.ico"}
)

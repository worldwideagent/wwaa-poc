"""Canonical genesis, real SQLite journal views, and real checkpoint signatures."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from wwaa_core.canonical import dumps, format_amount, format_hex, format_index, parse_index
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.secret import KeyPair, generate_kem_keypair, generate_sig_keypair, sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, Stage
from wwaa_core.mandates import make_key_record
from wwaa_core.types import example_for, record_digest, validate
from wwaa_ledger.checkpoint import (
    DEFAULT_COMPARTMENTS,
    FinalizedCheckpoint,
    build_checkpoint,
    finalize_checkpoint,
)
from wwaa_ledger.journal import Journal
from wwaa_ledger.quorum import SigningProfile, create_validator_vote, key_id_for
from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.state import state_digest as journal_state_digest
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp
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
from wwaa_services.bootstrap import (
    ColdAcceptanceSignature,
    ColdDevicePublicRecord,
    Genesis,
    PeerDirectory,
    PublicKeyBundle,
    PublicKeyRecord,
    SeedConfig,
    SignerPublicRecord,
    ValidatorPublicRecord,
    build_acceptance_signing_material,
    build_genesis,
    load,
    load_peers,
    load_seed,
    read_validator_public_record,
)
from wwaa_services.inspector import VerificationAnchors, create_app
from wwaa_services.ledger_node.contract import (
    FinalizedCheckpointView,
    JournalEntryView,
    LedgerClientError,
    LedgerHoldResponse,
    LedgerJournalPageResponse,
    SequencerHealthResponse,
)
from wwaa_services.ledger_node.core import InProcessLedger
from wwaa_services.ledger_node.sequencer import service as sequencer_service

HOSTILE_TEXT = "<script>window.__application_text_executed = true</script><img src=x onerror=alert(1)>"
EVENT_ID = "utilization-event-2"
D1 = digest_text(digest("wwaa-poc/v1/test.inspector", b"d1"))
D2 = digest_text(digest("wwaa-poc/v1/test.inspector", b"d2"))


def _keypair(suite: str) -> KeyPair:
    if suite == SUITE_FRODOKEM_640_SHAKE:
        return generate_kem_keypair(suite)
    return generate_sig_keypair(suite)


def _public_record(suite: str, keypair: KeyPair) -> PublicKeyRecord:
    record = make_key_record(suite, keypair.public_key)
    return PublicKeyRecord(
        key_id=key_id_for(record),
        suite_id=suite,
        public_key_hex=record["public_key"],
        key=record,
    )


@dataclass(frozen=True, slots=True)
class KeyMaterial:
    seed: SeedConfig
    peers: PeerDirectory
    signers: dict[str, SignerPublicRecord]
    cold_device: ColdDevicePublicRecord
    validators: dict[SigningProfile, dict[str, ValidatorPublicRecord]]
    validator_keypairs: dict[SigningProfile, dict[str, KeyPair]]
    cold_keypairs: dict[str, KeyPair] = field(repr=False)


@pytest.fixture(scope="session")
def key_material() -> KeyMaterial:
    """Generate real public records once for both bootstrap validator profiles."""
    seed = load_seed(Path("deploy/seed/seed.v1.json"))
    peers = load_peers(Path("deploy/seed/peers.v1.json"))
    signers: dict[str, SignerPublicRecord] = {}
    for runtime in seed.runtimes:
        delegate = _keypair(SUITE_SLH_DSA_128F)
        adjudicator = _keypair(SUITE_SLH_DSA_128F)
        kem = _keypair(SUITE_FRODOKEM_640_SHAKE)
        signers[runtime.signer_id] = SignerPublicRecord(
            holder_id=runtime.signer_id,
            delegate=_public_record(SUITE_SLH_DSA_128F, delegate),
            adjudicator=_public_record(SUITE_SLH_DSA_128F, adjudicator),
            kem=_public_record(SUITE_FRODOKEM_640_SHAKE, kem),
        )
    cold_pairs = {
        account_id: _keypair(SUITE_SLH_DSA_128S) for account_id in seed.keyed_account_ids()
    }
    cold_keys = {
        account_id: _public_record(SUITE_SLH_DSA_128S, pair)
        for account_id, pair in cold_pairs.items()
    }
    cold = ColdDevicePublicRecord(holder_id="cold-device", owners=cold_keys)
    signing_material = build_acceptance_signing_material(seed, cold)

    def sign_acceptance(item: Any) -> tuple[str, ColdAcceptanceSignature]:
        context = item.signed_context
        signature = sign(
            SUITE_SLH_DSA_128S,
            cold_pairs[item.account_id].secret_key,
            dumps(context),
        )
        block = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": item.cold_root_key_id,
                "sig": format_hex(signature),
                "ctx": context,
            },
        )
        return item.acceptance_id, ColdAcceptanceSignature(
            acceptance_id=item.acceptance_id,
            account_id=item.account_id,
            acceptance_digest=item.acceptance_digest,
            signature=block,
        )

    previous_stack_size = threading.stack_size(8 * 1024 * 1024)
    try:
        with ThreadPoolExecutor(max_workers=len(signing_material)) as pool:
            acceptances = dict(pool.map(sign_acceptance, signing_material))
    finally:
        threading.stack_size(previous_stack_size)
    cold = ColdDevicePublicRecord(
        holder_id="cold-device",
        owners=cold_keys,
        acceptances=acceptances,
    )
    validators: dict[SigningProfile, dict[str, ValidatorPublicRecord]] = {}
    keypairs: dict[SigningProfile, dict[str, KeyPair]] = {}
    for profile in SigningProfile:
        records: dict[str, ValidatorPublicRecord] = {}
        pairs: dict[str, KeyPair] = {}
        for validator_id in seed.validators.ids:
            pair = _keypair(profile.suite_id)
            pairs[validator_id] = pair
            records[validator_id] = ValidatorPublicRecord(
                validator_id=validator_id,
                key=_public_record(profile.suite_id, pair),
            )
        validators[profile] = records
        keypairs[profile] = pairs
    return KeyMaterial(seed, peers, signers, cold, validators, keypairs, cold_pairs)


@dataclass(frozen=True, slots=True)
class GenesisPair:
    test: Genesis
    production: Genesis


def _bootstrap_genesis(material: KeyMaterial, profile: SigningProfile, path: Path) -> Genesis:
    bundle = PublicKeyBundle(
        signers=material.signers,
        cold_device=material.cold_device,
        validators=material.validators[profile],
        actors={},
    )
    built = build_genesis(
        material.seed,
        bundle,
        material.peers,
        demo_hooks=True,
        signing_profile=profile,
    )
    path.write_bytes(built.canonical_bytes)
    loaded = load(path)
    assert loaded.canonical_bytes == path.read_bytes()
    return loaded


@pytest.fixture(scope="session")
def genesis_pair(
    key_material: KeyMaterial,
    tmp_path_factory: pytest.TempPathFactory,
) -> GenesisPair:
    directory = tmp_path_factory.mktemp("inspector_genesis")
    return GenesisPair(
        test=_bootstrap_genesis(key_material, SigningProfile.TEST_128F, directory / "test-genesis.json"),
        production=_bootstrap_genesis(
            key_material,
            SigningProfile.PRODUCTION_128S,
            directory / "production-genesis.json",
        ),
    )


def _operation(
    tx_id: str,
    op: LedgerOp,
    idem_key: str,
    fields: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = {
        "schema": f"wwaa-poc/{PAYLOAD_TYPE[op]}/1",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": FIXTURE_ASSET_EXPONENT,
        **fields,
    }
    transaction = {
        "schema": "wwaa-poc/ledger.transaction/1",
        "tx_id": tx_id,
        "op": op.value,
        "idem_key": idem_key,
        "principal_id": "acct-a",
        "payload_digest": digest_text(record_digest(PAYLOAD_TYPE[op], payload)),
        "reversal_of": None,
        "decision_ref": None,
        "postings": [],
    }
    return transaction, payload


def _real_journal() -> Journal:
    connection = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA_SQL)
    book = Journal(connection)
    operations = [
        (
            _operation(
                "tx-1",
                LedgerOp.ISSUE_FIXTURE,
                "fixture-1",
                {"beneficiary_account": "spendable:acct-a", "amount": "20000000"},
            ),
            None,
        ),
        (
            _operation(
                "tx-2",
                LedgerOp.BOND_POST,
                "cover-1",
                {
                    "bond_terms_digest": D1,
                    "payer_account": "spendable:acct-a",
                    "bond_account": "bond_free:cover-a",
                    "amount": "1000000",
                },
            ),
            {"claimant_account": "spendable:payee-a"},
        ),
        (
            _operation(
                "tx-3",
                LedgerOp.HOLD_OPEN,
                "hold-1",
                {
                    "hold_id": "hold-1",
                    "term_cid": D1,
                    "dispatch_digest": D2,
                    "payer_account": "spendable:acct-a",
                    "hold_account": "hold:hold-1",
                    "amount": "10000000",
                    "max_hold_epochs": "24",
                },
            ),
            {"bond_account": "bond_free:cover-a", "default_action": "settle"},
        ),
        (
            _operation(
                "tx-4",
                LedgerOp.HOLD_SETTLE,
                EVENT_ID,
                {
                    "hold_id": "hold-1",
                    "hold_account": "hold:hold-1",
                    "payee_account": "spendable:payee-a",
                    "amount": "10000000",
                    "basis_digest": D2,
                },
            ),
            {
                "fee": "200000",
                "weights": [
                    {"beneficiary": "spendable:publisher", "weight": 70},
                    {
                        "beneficiary": "spendable:pool-1",
                        "weight": 28,
                        "children": [
                            {"beneficiary": "spendable:pool-a", "weight": 60},
                            {"beneficiary": "spendable:pool-b", "weight": 40},
                        ],
                    },
                    {"beneficiary": "commons:reserve", "weight": 2},
                ],
            },
        ),
    ]
    for (transaction, payload), supplement in operations:
        book.apply(transaction, payload, supplement)
    book.verify()
    return book


def _journal_transactions(book: Journal) -> list[dict[str, Any]]:
    transactions: list[dict[str, Any]] = []
    for operation in book.operations():
        postings = [
            {
                "schema": "wwaa-poc/ledger.posting/1",
                "ordinal": format_index(row["ordinal"]),
                "account_ref": row["account_ref"],
                "asset_id": row["asset_id"],
                "exponent": int(row["exponent"]),
                "direction": row["direction"],
                "amount": format_amount(int(row["amount"])),
            }
            for row in book.postings_for(operation.tx_id)
        ]
        transactions.append(
            validate(
                "ledger.transaction",
                {
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": operation.tx_id,
                    "op": operation.op,
                    "idem_key": operation.idem_key,
                    "principal_id": operation.principal_id,
                    "payload_digest": operation.payload_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": postings,
                },
            )
        )
    return transactions


def _signed_blocks(
    profile: SigningProfile,
    keypairs: dict[str, KeyPair],
    anchors: VerificationAnchors,
    transactions: list[dict[str, Any]],
    *,
    split_batches: bool,
) -> tuple[FinalizedCheckpoint, ...]:
    batches = [transactions[:3], transactions[3:]] if split_batches else [transactions]
    blocks: list[FinalizedCheckpoint] = []
    previous_digest: str | None = None
    prior_events: list[dict[str, Any]] = []
    for height, batch in enumerate(batches):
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
            epoch=height + 1,
            issued_at=100 + height,
        )
        votes = []
        for validator_id, keypair in sorted(keypairs.items())[:2]:
            votes.append(
                create_validator_vote(
                    proposed.body,
                    key_record=anchors.key_records[key_id_for(make_key_record(profile.suite_id, keypair.public_key))],
                    sign_fn=lambda suite, message, pair=keypair: sign(suite, pair.secret_key, message),
                    validator_id=validator_id,
                    execution_domain_digest=anchors.execution_domain_digest,
                    signing_profile=profile,
                )
            )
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
    return tuple(blocks)


@dataclass(frozen=True, slots=True)
class ProtocolState:
    genesis: Genesis
    anchors: VerificationAnchors
    blocks: tuple[FinalizedCheckpoint, ...]
    journal: Journal
    profile: SigningProfile


@pytest.fixture(scope="session")
def protocol_state(
    key_material: KeyMaterial,
    genesis_pair: GenesisPair,
) -> Iterator[ProtocolState]:
    book = _real_journal()
    anchors = VerificationAnchors.from_genesis(genesis_pair.test)
    blocks = _signed_blocks(
        SigningProfile.TEST_128F,
        key_material.validator_keypairs[SigningProfile.TEST_128F],
        anchors,
        _journal_transactions(book),
        split_batches=True,
    )
    try:
        yield ProtocolState(genesis_pair.test, anchors, blocks, book, SigningProfile.TEST_128F)
    finally:
        book.close()


@pytest.fixture(scope="session")
def production_state(
    key_material: KeyMaterial,
    genesis_pair: GenesisPair,
    protocol_state: ProtocolState,
) -> ProtocolState:
    anchors = VerificationAnchors.from_genesis(genesis_pair.production)
    blocks = _signed_blocks(
        SigningProfile.PRODUCTION_128S,
        key_material.validator_keypairs[SigningProfile.PRODUCTION_128S],
        anchors,
        _journal_transactions(protocol_state.journal),
        split_batches=False,
    )
    return ProtocolState(
        genesis_pair.production,
        anchors,
        blocks,
        protocol_state.journal,
        SigningProfile.PRODUCTION_128S,
    )


def new_ledger(key_material: KeyMaterial) -> InProcessLedger:
    """Create an isolated sequencer and three validators for a fresh chain."""
    def genesis_factory(pub_dirs: dict[str, Path]) -> Genesis:
        validators = {
            validator_id: read_validator_public_record(
                pub_dir,
                expected_validator_id=validator_id,
                signing_profile=SigningProfile.TEST_128F,
            )
            for validator_id, pub_dir in pub_dirs.items()
        }
        bundle = PublicKeyBundle(
            signers=key_material.signers,
            cold_device=key_material.cold_device,
            validators=validators,
            actors={},
        )
        return build_genesis(
            key_material.seed,
            bundle,
            key_material.peers,
            demo_hooks=True,
            signing_profile=SigningProfile.TEST_128F,
        )

    return InProcessLedger(
        genesis_factory=genesis_factory,
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=True,
    )


@pytest.fixture(scope="session")
def live_ledger(key_material: KeyMaterial) -> Iterator[InProcessLedger]:
    """Collect all three genesis votes for the inspector's one-rejected-vote case."""
    with ExitStack() as services:
        ledger = new_ledger(key_material)
        # A two-vote block is valid but cannot demonstrate a spare vote. Let
        # genesis collect the third reply within its existing overall deadline.
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(sequencer_service, "THIRD_VOTE_GRACE_MS", ledger.quorum_timeout_ms)
            services.enter_context(ledger)
        yield ledger


def read_hold(book: Journal, hold_id: str) -> LedgerHoldResponse:
    """Answer a hold read with the sequencer's own code over a test journal."""
    service = SimpleNamespace(
        _state_lock=nullcontext(),
        _guard_storage_read=lambda _what: nullcontext(),
        _journal=book,
        genesis=SimpleNamespace(ledger=SimpleNamespace(exponent=FIXTURE_ASSET_EXPONENT)),
    )
    return sequencer_service.SequencerService.get_ledger_hold(service, hold_id)


class FakeLedger:
    """Sequencer-contract substitute whose journal responses come from real SQLite views."""

    def __init__(self, state: ProtocolState) -> None:
        self.state = state
        self.book = state.journal
        self.journal_override: LedgerJournalPageResponse | None = None
        self.journal_view_reads = 0

    def get_healthz(self) -> SequencerHealthResponse:
        latest = self.state.blocks[-1]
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
        return FinalizedCheckpointView.model_validate(self.state.blocks[-1].to_dict())

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        for block in self.state.blocks:
            if block.body["sequence"] == seq:
                return FinalizedCheckpointView.model_validate(block.to_dict())
        raise LedgerClientError(status_code=404, code="NOT_FOUND", detail="missing checkpoint")

    def entries(self) -> list[JournalEntryView]:
        self.journal_view_reads += 1
        return [
            JournalEntryView(
                seq=str(index),
                checkpoint_seq="0" if index < 3 else str(self.state.blocks[-1].body["sequence"]),
                recorded_epoch=str(operation.ledger_epoch),
                transaction=transaction,
            )
            for index, (operation, transaction) in enumerate(
                zip(self.book.operations(), _journal_transactions(self.book), strict=True)
            )
        ]

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        return read_hold(self.book, hold_id)

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        if self.journal_override is not None:
            return self.journal_override
        start = 0 if after_seq is None else parse_index(after_seq) + 1
        entries = [entry for entry in self.entries() if parse_index(entry.seq) >= start]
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
        return journal_state_digest(self.book)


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
def client(protocol_state: ProtocolState, ledger: FakeLedger, node: FakeNode) -> Iterator[TestClient]:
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

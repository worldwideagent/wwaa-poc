"""501 unimplemented, strict validation, gate/chain conversion, and round-trip tests for ledger contracts."""

from __future__ import annotations

import copy

import httpx
import pytest
from pydantic import ValidationError, create_model
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark
from wwaa_core.merkle import MerkleProof
from wwaa_core.types import example_for
from wwaa_ledger.checkpoint import (
    COMPARTMENT_LEAF_SCHEMA,
    COMPARTMENT_MANIFEST_SCHEMA,
    DEFAULT_BLINDING_HEX,
    FinalizedCheckpoint,
)
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    CompartmentLeafView,
    CompartmentManifestView,
    FinalizedCheckpointView,
    InclusionProofResponse,
    JournalEntryView,
    LedgerAccountResponse,
    LedgerAccountRow,
    LedgerClientError,
    LedgerHoldResponse,
    LedgerJournalPageResponse,
    LedgerOperationStatusResponse,
    LedgerOpRequest,
    LedgerOpResponse,
    LedgerProblemError,
    LedgerStreamEvent,
    LedgerStreamResponse,
    MerkleProofView,
    PolicyUpdateRequest,
    PolicyUpdateResponse,
    SequencerClient,
    SequencerHealthResponse,
    SyncASGITransport,
    UnimplementedSequencerBackend,
    UnimplementedValidatorBackend,
    ValidatorClient,
    ValidatorFinalRequest,
    ValidatorFinalResponse,
    ValidatorHealthResponse,
    ValidatorProposalRequest,
    ValidatorProposalResponse,
    create_sequencer_app,
    create_validator_app,
)

D1 = "s512:" + "11" * 64
D2 = "s512:" + "22" * 64
D3 = "s512:" + "33" * 64
HEX64 = "aa" * 64


def _sample_manifest() -> CompartmentManifestView:
    return CompartmentManifestView(
        schema=COMPARTMENT_MANIFEST_SCHEMA,
        compartments=[
            CompartmentLeafView(
                label="postings",
                schema=COMPARTMENT_LEAF_SCHEMA,
                revision_root=D1,
                blinding=DEFAULT_BLINDING_HEX,
            )
        ],
        tx_root=D2,
        tx_count="1",
    )


def _sample_finalized_checkpoint(profile: str = "production-128s") -> FinalizedCheckpointView:
    vote = example_for("validator.signature")
    if profile == "test-128f":
        vote = copy.deepcopy(vote)
        vote["signing_profile"] = "test-128f"
        vote["signature"]["alg"] = "slh-dsa-shake-128f"
        vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128f"
    else:
        vote = copy.deepcopy(vote)
        vote["signature"]["alg"] = "slh-dsa-shake-128s"
        vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128s"
    return FinalizedCheckpointView(
        signing_profile=profile,  # type: ignore[arg-type]
        body_digest=vote["body_digest"],
        tx_root=D2,
        compartment_manifest=_sample_manifest(),
        body=example_for("ledger.checkpoint"),
        signatures=[vote],
    )


def _sample_policy_update_req() -> PolicyUpdateRequest:
    return PolicyUpdateRequest(
        record_type="auth.policy_update",
        body=example_for("auth.policy_update"),
        signature=example_for("signature.block"),
        new_keyset=example_for("keyset"),
        new_keys={D1: example_for("key")},
    )


@pytest.mark.unit
def test_sequencer_and_validator_unimplemented_501() -> None:
    seq_app = create_sequencer_app(UnimplementedSequencerBackend())
    val_app = create_validator_app(UnimplementedValidatorBackend())

    op_req = LedgerOpRequest(operation_id="op-1", envelope=example_for("wwap.envelope"))
    pol_req = _sample_policy_update_req()
    prop_req = ValidatorProposalRequest(
        signing_profile="production-128s",
        execution_domain_digest=D1,
        body=example_for("ledger.checkpoint"),
        body_digest=D2,
        tx_root=D3,
        compartment_manifest=_sample_manifest(),
        envelopes=[example_for("wwap.envelope")],
        transactions=[example_for("ledger.transaction")],
    )
    final_req = ValidatorFinalRequest(finalized_checkpoint=_sample_finalized_checkpoint())

    with SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app)) as client:
        for call in (
            lambda: client.get_healthz(),
            lambda: client.submit_ledger_op(op_req, idempotency_key="k-1"),
            lambda: client.submit_policy_update(pol_req, idempotency_key="k-2"),
            lambda: client.get_ledger_operation("op-1"),
            lambda: client.get_account_status("acct-a"),
            lambda: client.get_latest_checkpoint(),
            lambda: client.get_checkpoint("1"),
            lambda: client.get_inclusion_proof(D1),
            lambda: client.get_ledger_account("acct-a"),
            lambda: client.get_ledger_hold("hold-1"),
            lambda: client.get_ledger_journal(),
            lambda: client.get_ledger_stream(),
        ):
            with pytest.raises(LedgerClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501
            assert exc_info.value.code == "NOT_IMPLEMENTED"

    with ValidatorClient("http://validator-1:7300", transport=SyncASGITransport(val_app)) as vclient:
        for call in (
            lambda: vclient.get_healthz(),
            lambda: vclient.submit_validator_proposal(prop_req, idempotency_key="v-1"),
            lambda: vclient.submit_validator_final(final_req, idempotency_key="v-2"),
        ):
            with pytest.raises(LedgerClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501
            assert exc_info.value.code == "NOT_IMPLEMENTED"


@pytest.mark.unit
def test_ledger_strictness_missing_idempotency_extra_fields_and_floats() -> None:
    seq_app = create_sequencer_app(UnimplementedSequencerBackend())
    val_app = create_validator_app(UnimplementedValidatorBackend())
    op_body = LedgerOpRequest(operation_id="op-1", envelope=example_for("wwap.envelope")).model_dump(mode="json")

    with httpx.Client(base_url="http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app)) as raw:
        # Missing Idempotency-Key -> 400.
        assert raw.post("/ledger/v1/ops", json=op_body).status_code == 400
        # Extra field -> 400.
        assert (
            raw.post("/ledger/v1/ops", headers={"Idempotency-Key": "k-1"}, json={**op_body, "extra": 1}).status_code
            == 400
        )
        # Non-successor policy epoch -> 400.
        bad_pol = _sample_policy_update_req().model_dump(mode="json")
        bad_pol["body"]["policy_epoch"] = "99"
        assert raw.post("/ledger/v1/policy-updates", headers={"Idempotency-Key": "k-2"}, json=bad_pol).status_code == 400

    with httpx.Client(base_url="http://validator-1:7300", transport=SyncASGITransport(val_app)) as raw:
        bad_tx = copy.deepcopy(example_for("ledger.transaction"))
        bad_tx["postings"][0]["amount"] = 100.5
        prop_body = {
            "signing_profile": "production-128s",
            "execution_domain_digest": D1,
            "body": example_for("ledger.checkpoint"),
            "body_digest": D2,
            "tx_root": D3,
            "compartment_manifest": _sample_manifest().model_dump(mode="json", by_alias=True),
            "envelopes": [],
            "transactions": [bad_tx],
        }
        # Float amount inside transaction -> 400.
        assert raw.post("/validator/v1/proposals", headers={"Idempotency-Key": "v-f"}, json=prop_body).status_code == 400
        # Missing Idempotency-Key -> 400.
        assert raw.post("/validator/v1/finals", json={}).status_code == 400


class _MockSequencerBackend:
    def __init__(self, *, conflict_policy_update: bool = False) -> None:
        self._conflict = conflict_policy_update

    def get_healthz(self) -> SequencerHealthResponse:
        return SequencerHealthResponse(
            status="ok",
            issuer="ledger-sequencer",
            current_epoch="2",
            latest_checkpoint_seq="1",
            latest_checkpoint_digest=D1,
            validator_set_digest=D2,
            threshold=2,
        )

    def submit_ledger_op(self, body: LedgerOpRequest, *, idempotency_key: str) -> LedgerOpResponse:
        return LedgerOpResponse(
            operation_id=body.operation_id,
            status="FINAL",
            tx_id="tx-1",
            tx_digest=D1,
            receipt=example_for("vouch.receipt"),
            checkpoint_seq="1",
            checkpoint_digest=D2,
            inclusion_proof=MerkleProofView(index=0, size=1, path_hex=[]),
        )

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        if self._conflict:
            raise LedgerProblemError.from_reason(
                ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                "expected policy epoch did not match current epoch",
            )
        return PolicyUpdateResponse(
            account_id=body.body["account_id"],
            policy_epoch=body.body["policy_epoch"],
            status="FINAL",
            policy_state=example_for("account.policy_state"),
            unresolved_effects_digest=D3,
            checkpoint_seq="2",
            checkpoint_digest=D2,
        )

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse:
        return LedgerOperationStatusResponse(
            operation_id=operation_id,
            original_operation_id=operation_id,
            status="FINAL",
            stage=Stage.CONFIRMED,
            tx_id="tx-1",
            receipt=example_for("vouch.receipt"),
            checkpoint_seq="1",
            checkpoint_digest=D2,
            inclusion_proof=MerkleProofView(index=0, size=2, path_hex=[HEX64]),
        )

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        key_rec = example_for("key")
        return AccountStatusResponse(
            account_id=account_id,
            policy_state=example_for("account.policy_state"),
            keyset=example_for("keyset"),
            keys={D1: key_rec},
            delegate_bindings={"delegate-a": [D1]},
            active_writer_fence=None,
            observed_epoch="5",
            max_status_age="10",
            checkpoint_seq="1",
            checkpoint_digest=D2,
            execution_domain_digest=D3,
            validator_set_digest=D1,
        )

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        return _sample_finalized_checkpoint("production-128s")

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        return _sample_finalized_checkpoint("test-128f")

    def get_inclusion_proof(self, leaf_digest: str) -> InclusionProofResponse:
        return InclusionProofResponse(
            leaf_digest=leaf_digest,
            checkpoint_seq="1",
            checkpoint_digest=D2,
            history_root=D3,
            proof=MerkleProofView(index=0, size=2, path_hex=[HEX64]),
        )

    def get_ledger_account(self, account_id: str) -> LedgerAccountResponse:
        return LedgerAccountResponse(
            account_id=account_id,
            current_epoch="2",
            checkpoint_seq="1",
            accounts=[
                LedgerAccountRow(
                    account_ref=f"spendable:{account_id}",
                    kind="spendable",
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    booked="1000000000",
                    ref_epoch="0",
                    live="999900000",
                )
            ],
        )

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        return LedgerHoldResponse(
            hold_id=hold_id,
            term_cid=D1,
            payer_account="spendable:acct-a",
            hold_account=f"hold:{hold_id}",
            asset_id=FIXTURE_ASSET_ID,
            exponent=FIXTURE_ASSET_EXPONENT,
            principal_amount="400000000",
            carry_amount="313278",
            locked_amount="400313278",
            booked="400313278",
            ref_epoch="0",
            live_amount="400313278",
            state="OPEN",
            max_hold_epochs="168",
        )

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        return LedgerJournalPageResponse(
            entries=[
                JournalEntryView(
                    seq="1",
                    checkpoint_seq="1",
                    recorded_epoch="0",
                    transaction=example_for("ledger.transaction"),
                )
            ],
            next_after_seq="1",
            has_more=False,
            sum_zero_verified=True,
        )

    def get_ledger_stream(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> LedgerStreamResponse:
        return LedgerStreamResponse(
            events=[
                LedgerStreamEvent(
                    seq="1",
                    event_id="evt-1",
                    event_type="CHECKPOINT_FINAL",
                    checkpoint_seq="1",
                    recorded_epoch="1",
                    payload={"sequence": "1"},
                )
            ],
            next_cursor="1",
            has_more=False,
        )


class _MockValidatorBackend:
    def get_healthz(self) -> ValidatorHealthResponse:
        return ValidatorHealthResponse(
            status="ok",
            validator_id="validator-1",
            validator_key_id=D1,
            head_sequence="0",
            signing_profile="production-128s",
        )

    def submit_validator_proposal(
        self,
        body: ValidatorProposalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorProposalResponse:
        vote = copy.deepcopy(example_for("validator.signature"))
        if body.signing_profile == "test-128f":
            vote["signing_profile"] = "test-128f"
            vote["signature"]["alg"] = "slh-dsa-shake-128f"
            vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128f"
        else:
            vote["signature"]["alg"] = "slh-dsa-shake-128s"
            vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128s"
        return ValidatorProposalResponse(
            validator_id="validator-1",
            sequence=body.body["sequence"],
            body_digest=vote["body_digest"],
            signing_profile=body.signing_profile,
            accepted=True,
            vote=vote,
        )

    def submit_validator_final(
        self,
        body: ValidatorFinalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorFinalResponse:
        return ValidatorFinalResponse(
            validator_id="validator-1",
            sequence=body.finalized_checkpoint.body["sequence"],
            body_digest=body.finalized_checkpoint.body_digest,
            applied=True,
            head_sequence=body.finalized_checkpoint.body["sequence"],
        )


@pytest.mark.unit
def test_sequencer_and_validator_roundtrips_and_core_conversions() -> None:
    seq_app = create_sequencer_app(_MockSequencerBackend())
    with SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app)) as client:
        assert client.get_healthz().threshold == 2

        op_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-1", envelope=example_for("wwap.envelope")),
            idempotency_key="op-k-1",
        )
        assert op_res.status == "FINAL"
        assert op_res.inclusion_proof is not None
        assert isinstance(op_res.inclusion_proof.to_merkle_proof(), MerkleProof)

        pol_res = client.submit_policy_update(_sample_policy_update_req(), idempotency_key="pol-k-1")
        assert pol_res.status == "FINAL"

        op_status = client.get_ledger_operation("op-1")
        assert op_status.stage is Stage.CONFIRMED

        # AccountStatusResponse directly constructs the gate's AccountStateSnapshot & PolicyWatermark.
        acct_status = client.get_account_status("acct-a")
        snapshot = acct_status.to_account_state_snapshot()
        watermark = acct_status.to_policy_watermark()
        assert isinstance(snapshot, AccountStateSnapshot)
        assert isinstance(watermark, PolicyWatermark)
        assert watermark.observed_epoch == 5
        assert watermark.max_status_age == 10
        assert snapshot.delegate_bindings["delegate-a"] == frozenset({D1})

        # Latest (128s) and seq (128f) checkpoints convert cleanly to FinalizedCheckpoint.
        latest = client.get_latest_checkpoint()
        assert isinstance(latest.to_finalized_checkpoint(), FinalizedCheckpoint)
        seq_cp = client.get_checkpoint("1")
        assert seq_cp.signing_profile == "test-128f"
        assert isinstance(seq_cp.to_finalized_checkpoint(), FinalizedCheckpoint)

        proof = client.get_inclusion_proof(D1)
        assert isinstance(proof.proof.to_merkle_proof(), MerkleProof)

        assert client.get_ledger_account("acct-a").accounts[0].kind == "spendable"
        assert client.get_ledger_hold("hold-1").locked_amount == "400313278"
        assert client.get_ledger_journal(op=LedgerOp.ISSUE_FIXTURE).sum_zero_verified is True
        assert client.get_ledger_stream(cursor="0", wait_ms=0).next_cursor == "1"

    # CAS conflict 409 error mapping.
    conflict_app = create_sequencer_app(_MockSequencerBackend(conflict_policy_update=True))
    with SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(conflict_app)) as c:
        with pytest.raises(LedgerClientError) as exc_info:
            c.submit_policy_update(_sample_policy_update_req(), idempotency_key="pol-conflict")
        assert exc_info.value.status_code == 409
        assert exc_info.value.code == "POLICY_EPOCH_CAS_CONFLICT"
        assert ReasonCode.POLICY_EPOCH_CAS_CONFLICT in exc_info.value.reason_codes

    # Validator client round trips (both 128s and 128f profiles).
    val_app = create_validator_app(_MockValidatorBackend())
    with ValidatorClient("http://validator-1:7300", transport=SyncASGITransport(val_app)) as vclient:
        assert vclient.get_healthz().validator_id == "validator-1"
        for profile in ("production-128s", "test-128f"):
            prop = vclient.submit_validator_proposal(
                ValidatorProposalRequest(
                    signing_profile=profile,  # type: ignore[arg-type]
                    execution_domain_digest=D1,
                    body=example_for("ledger.checkpoint"),
                    body_digest=D2,
                    tx_root=D3,
                    compartment_manifest=_sample_manifest(),
                    envelopes=[example_for("wwap.envelope")],
                    transactions=[example_for("ledger.transaction")],
                ),
                idempotency_key=f"vp-{profile}",
            )
            assert prop.accepted is True
            assert prop.vote is not None

            fin = vclient.submit_validator_final(
                ValidatorFinalRequest(finalized_checkpoint=_sample_finalized_checkpoint(profile)),
                idempotency_key=f"vf-{profile}",
            )
            assert fin.applied is True


@pytest.mark.unit
def test_unmarked_128f_validator_vote_is_refused_by_contract_models() -> None:
    """Amendment 1: an unmarked 128f vote (missing signing_profile='test-128f') must be rejected."""
    from pydantic import ValidationError

    unmarked_vote = copy.deepcopy(example_for("validator.signature"))
    unmarked_vote["signature"]["alg"] = "slh-dsa-shake-128f"
    unmarked_vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128f"
    unmarked_vote.pop("signing_profile", None)

    for declared_profile in ("production-128s", "test-128f"):
        with pytest.raises(ValidationError):
            FinalizedCheckpointView(
                signing_profile=declared_profile,  # type: ignore[arg-type]
                body_digest=unmarked_vote["body_digest"],
                tx_root=D2,
                compartment_manifest=_sample_manifest(),
                body=example_for("ledger.checkpoint"),
                signatures=[unmarked_vote],
            )
        with pytest.raises(ValidationError):
            ValidatorProposalResponse(
                validator_id="validator-1",
                sequence="1",
                body_digest=unmarked_vote["body_digest"],
                signing_profile=declared_profile,  # type: ignore[arg-type]
                accepted=True,
                vote=unmarked_vote,
            )

    # Also rejected over HTTP POST /validator/v1/finals with 400 SCHEMA_INVALID.
    val_app = create_validator_app(UnimplementedValidatorBackend())
    bad_final_payload = {
        "finalized_checkpoint": {
            "schema": "wwaa-poc/finalized.checkpoint/1",
            "status": "ISSUED_FINAL",
            "signing_profile": "test-128f",
            "body_digest": unmarked_vote["body_digest"],
            "tx_root": D2,
            "compartment_manifest": _sample_manifest().model_dump(mode="json", by_alias=True),
            "body": example_for("ledger.checkpoint"),
            "signatures": [unmarked_vote],
        }
    }
    with httpx.Client(base_url="http://validator-1:7300", transport=SyncASGITransport(val_app)) as raw:
        resp = raw.post(
            "/validator/v1/finals",
            headers={"Idempotency-Key": "vf-unmarked-128f"},
            json=bad_final_payload,
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "SCHEMA_INVALID"


@pytest.mark.unit
def test_ledger_op_request_evidence_validation_and_unsigned_observation_settlement() -> None:
    """Ruling 15 + Amendment 4: LedgerOpRequest.evidence validates co-signed observations and equivocation bodies."""
    from wwaa_core.dst import digest_text
    from wwaa_core.types import record_digest
    from wwaa_services.ledger_node.contract import LedgerEvidenceItem

    # Unsigned HOLD_SETTLE instruction envelope (no new delegate signature; settles via evidence).
    settle_payload = copy.deepcopy(example_for("vouch.instruction"))
    settle_payload["op"] = "HOLD_SETTLE"
    unsigned_settle_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "vouch.instruction",
        "payload": settle_payload,
        "att": [],
    }

    # 1. Co-signed obs.cosigned envelope + standalone obs.cosigned + obs.statement envelope with 2 sigs.
    obs_cosigned = example_for("obs.cosigned")
    obs_cosigned_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "obs.cosigned",
        "payload": obs_cosigned,
        "att": [],
    }
    obs_stmt_cosigned_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "obs.statement",
        "payload": copy.deepcopy(obs_cosigned["statement"]),
        "att": copy.deepcopy(obs_cosigned["att"]),
    }

    # 2. Amendment 4 equivocation.evidence carrying two checkpoint bodies matching body digests.
    cp1 = copy.deepcopy(example_for("ledger.checkpoint"))
    cp2 = copy.deepcopy(example_for("ledger.checkpoint"))
    cp2["history_size"] = "2"
    d_cp1 = digest_text(record_digest("ledger.checkpoint", cp1))
    d_cp2 = digest_text(record_digest("ledger.checkpoint", cp2))
    eq_cp = copy.deepcopy(example_for("equivocation.evidence"))
    eq_cp["first_body_digest"] = d_cp1
    eq_cp["second_body_digest"] = d_cp2
    eq_cp["first_signature"]["ctx"]["payload_digest"] = d_cp1
    eq_cp["second_signature"]["ctx"]["payload_digest"] = d_cp2
    eq_cp["first_checkpoint"] = cp1
    eq_cp["second_checkpoint"] = cp2

    eq_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "equivocation.evidence",
        "payload": eq_cp,
        "att": [],
    }

    req = LedgerOpRequest(
        operation_id="op-settle-evidence-1",
        envelope=unsigned_settle_env,
        evidence=[
            LedgerEvidenceItem(record_type="wwap.envelope", body=obs_cosigned_env),
            LedgerEvidenceItem(record_type="wwap.envelope", body=obs_stmt_cosigned_env),
            LedgerEvidenceItem(record_type="obs.cosigned", body=obs_cosigned),
            LedgerEvidenceItem(record_type="equivocation.evidence", body=eq_cp),
            LedgerEvidenceItem(record_type="wwap.envelope", body=eq_env),
        ],
    )
    assert len(req.evidence) == 5

    # Round-trip through in-process sequencer app & client.
    seq_app = create_sequencer_app(_MockSequencerBackend())
    with SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app)) as client:
        res = client.submit_ledger_op(req, idempotency_key="k-ev-ok")
        assert res.status == "FINAL"

    # Negative validation cases must all fail with HTTP 400 SCHEMA_INVALID.
    bad_single_sig_obs_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "obs.statement",
        "payload": copy.deepcopy(obs_cosigned["statement"]),
        "att": [copy.deepcopy(obs_cosigned["att"][0])],
    }
    bad_eq_missing_second = copy.deepcopy(eq_cp)
    bad_eq_missing_second.pop("second_checkpoint")

    bad_items = [
        {"record_type": "wwap.envelope", "body": example_for("wwap.envelope")},
        {"record_type": "wwap.envelope", "body": bad_single_sig_obs_env},
        {"record_type": "equivocation.evidence", "body": bad_eq_missing_second},
        {"record_type": "commerce.quote", "body": example_for("commerce.quote")},
    ]
    with httpx.Client(base_url="http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app)) as raw:
        for idx, bad_item in enumerate(bad_items):
            payload = {
                "operation_id": f"op-bad-ev-{idx}",
                "envelope": unsigned_settle_env,
                "evidence": [bad_item],
            }
            resp = raw.post(
                "/ledger/v1/ops",
                headers={"Idempotency-Key": f"k-ev-bad-{idx}"},
                json=payload,
            )
            assert resp.status_code == 400, f"expected 400 for bad evidence #{idx}"
            assert resp.json()["code"] == "SCHEMA_INVALID"


@pytest.mark.unit
def test_ledger_hold_response_bond_lien_released_is_optional_integer_string() -> None:
    """A hold payload validates with or without bond_lien_released; a non-integer string does not."""
    from pydantic import ValidationError

    payload = _MockSequencerBackend().get_ledger_hold("hold-1").model_dump(mode="json")
    payload.pop("bond_lien_released")

    omitted = LedgerHoldResponse.model_validate(payload)
    assert omitted.bond_lien_released is None

    released = LedgerHoldResponse.model_validate({**payload, "bond_lien_released": "313418"})
    assert released.bond_lien_released == "313418"

    explicit_null = LedgerHoldResponse.model_validate({**payload, "bond_lien_released": None})
    assert explicit_null.bond_lien_released is None

    with pytest.raises(ValidationError) as exc_info:
        LedgerHoldResponse.model_validate({**payload, "bond_lien_released": "1.5"})
    assert any(err["loc"] == ("bond_lien_released",) for err in exc_info.value.errors())


def test_a_reader_from_before_the_payers_part_refuses_the_page_by_its_name() -> None:
    """A node that does not know ``payer_amount`` must stop there and not name a wrong cost."""
    known = {name: field for name, field in JournalEntryView.model_fields.items() if name != "payer_amount"}
    older = create_model(
        "OlderEntryView", __base__=JournalEntryView.__base__, **{n: (f.annotation, f) for n, f in known.items()}
    )
    entry = JournalEntryView(
        seq="1", checkpoint_seq="1", recorded_epoch="0", transaction=example_for("ledger.transaction"), payer_amount="5"
    ).model_dump(mode="json")
    with pytest.raises(ValidationError, match=r"payer_amount\n  Extra inputs are not permitted"):
        older.model_validate(entry)
    del entry["payer_amount"]
    assert older.model_validate(entry).seq == "1"
    assert JournalEntryView.model_validate(entry).payer_amount is None

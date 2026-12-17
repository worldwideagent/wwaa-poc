"""Session-scoped cryptographic fixtures for CHAIN tests.

Uses real liboqs SLH-DSA keys and signatures throughout — no mocked crypto.
Keypairs and 128s signatures are created once per session so the whole
``tests/protocol/chain/`` suite stays well under the 45-second budget.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

import pytest
from wwaa_core.canonical import format_hex
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair, sign
from wwaa_core.dst import digest, digest_text
from wwaa_core.types import validate
from wwaa_ledger.checkpoint import (
    DEFAULT_COMPARTMENTS,
    FinalizedCheckpoint,
    build_checkpoint,
    finalize_checkpoint,
)
from wwaa_ledger.quorum import (
    SigningProfile,
    build_validator_set,
    create_validator_vote,
    key_id_for,
)

EXECUTION_DOMAIN_DIGEST: str = digest_text(digest("wwaa-poc/v1/domain.test", b"chain-test-domain-v1"))


@dataclass(frozen=True, slots=True)
class ValidatorIdentity:
    """One test validator with its real liboqs keypair and enrolled key record."""

    validator_id: str
    suite_id: str
    keypair: KeyPair
    key_record: dict[str, Any]
    key_id: str

    def sign_fn(self, suite: str, message: bytes) -> bytes:
        assert suite == self.suite_id
        return sign(suite, self.keypair.secret_key, message)


@dataclass(frozen=True, slots=True)
class ValidatorPool:
    """Three enrolled validators (2-of-3 quorum) plus optional non-member outsider."""

    profile: SigningProfile
    validators: tuple[ValidatorIdentity, ValidatorIdentity, ValidatorIdentity]
    outsider: ValidatorIdentity | None
    validator_set: dict[str, Any]
    key_records: dict[str, dict[str, Any]]
    all_key_records: dict[str, dict[str, Any]]


def make_validator(validator_id: str, suite_id: str) -> ValidatorIdentity:
    kp = generate_sig_keypair(suite_id)
    rec = validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": suite_id,
            "public_key": format_hex(kp.public_key),
        },
    )
    return ValidatorIdentity(
        validator_id=validator_id,
        suite_id=suite_id,
        keypair=kp,
        key_record=rec,
        key_id=key_id_for(rec),
    )


def make_pool(profile: SigningProfile, *, include_outsider: bool = True) -> ValidatorPool:
    suite_id = profile.suite_id
    vals = (
        make_validator("validator-1", suite_id),
        make_validator("validator-2", suite_id),
        make_validator("validator-3", suite_id),
    )
    outsider = make_validator("outsider-1", suite_id) if include_outsider else None
    vset = build_validator_set([v.key_record for v in vals], threshold=2)
    key_records = {v.key_id: v.key_record for v in vals}
    all_key_records = dict(key_records)
    if outsider is not None:
        all_key_records[outsider.key_id] = outsider.key_record
    return ValidatorPool(
        profile=profile,
        validators=vals,
        outsider=outsider,
        validator_set=vset,
        key_records=key_records,
        all_key_records=all_key_records,
    )


def make_substate_roots(block_num: int) -> dict[str, str]:
    """Deterministic journal-supplied sub-state roots for test block ``block_num``."""
    return {
        label: digest_text(digest("wwaa-poc/v1/test.substate", f"{label}:{block_num}".encode()))
        for label in DEFAULT_COMPARTMENTS
    }


def make_sample_tx(tx_num: int) -> dict[str, Any]:
    """Build a valid balanced ``ledger.transaction`` record for testing."""
    return validate(
        "ledger.transaction",
        {
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": f"tx-{tx_num}",
            "op": "ISSUE_FIXTURE",
            "idem_key": f"idem-{tx_num}",
            "principal_id": f"acct-{tx_num}",
            "payload_digest": digest_text(digest("wwaa-poc/v1/test.payload", f"payload-{tx_num}".encode())),
            "reversal_of": None,
            "decision_ref": None,
            "postings": [
                {
                    "schema": "wwaa-poc/ledger.posting/1",
                    "ordinal": "0",
                    "account_ref": "issuer",
                    "asset_id": "knc:fixture:wwaa-poc",
                    "exponent": 6,
                    "direction": "DEBIT",
                    "amount": str(1_000_000 * (tx_num + 1)),
                },
                {
                    "schema": "wwaa-poc/ledger.posting/1",
                    "ordinal": "1",
                    "account_ref": f"spendable:acct-{tx_num}",
                    "asset_id": "knc:fixture:wwaa-poc",
                    "exponent": 6,
                    "direction": "CREDIT",
                    "amount": str(1_000_000 * (tx_num + 1)),
                },
            ],
        },
    )


def build_signed_chain(
    pool: ValidatorPool,
    *,
    num_blocks: int = 3,
    signer_indices_per_block: tuple[tuple[int, ...], ...] | None = None,
) -> tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]]:
    """Build and sign a multi-block chain using real SLH-DSA signatures."""
    blocks: list[FinalizedCheckpoint] = []
    tx_batches: list[list[dict[str, Any]]] = []
    substate_list: list[dict[str, str]] = []
    prior_events: list[dict[str, Any]] = []
    prev_digest: str | None = None

    for height in range(num_blocks):
        batch = [make_sample_tx(height * 2 + 1), make_sample_tx(height * 2 + 2)]
        substates = make_substate_roots(height)
        proposed = build_checkpoint(
            height=height,
            previous_checkpoint_digest=prev_digest,
            block_transactions=batch,
            prior_events=prior_events,
            substate_roots=substates,
            validator_set=pool.validator_set,
            epoch=height + 1,
            issued_at=100 + height * 10,
        )
        indices = (
            signer_indices_per_block[height]
            if signer_indices_per_block is not None
            else (0, 1)
        )
        def _sign_one(i: int, body: dict[str, Any] = proposed.body) -> dict[str, Any]:
            return create_validator_vote(
                body,
                key_record=pool.validators[i].key_record,
                sign_fn=pool.validators[i].sign_fn,
                validator_id=pool.validators[i].validator_id,
                execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
                signing_profile=pool.profile,
            )

        if pool.profile is SigningProfile.PRODUCTION_128S and len(indices) > 1:
            # liboqs portable C SLH-DSA needs an 8 MiB stack on worker threads.
            prev_stack = threading.stack_size(8 * 1024 * 1024)
            try:
                with ThreadPoolExecutor(max_workers=len(indices)) as executor:
                    votes = list(executor.map(_sign_one, indices))
            finally:
                threading.stack_size(prev_stack)
        else:
            votes = [_sign_one(i) for i in indices]
        finalized = finalize_checkpoint(
            proposed,
            votes,
            validator_set=pool.validator_set,
            key_records=pool.key_records,
            signing_profile=pool.profile,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        )
        blocks.append(finalized)
        tx_batches.append(batch)
        substate_list.append(substates)
        prior_events.extend(batch)
        prev_digest = finalized.body_digest

    return blocks, tx_batches, substate_list


@pytest.fixture(scope="session")
def pool_128f() -> ValidatorPool:
    return make_pool(SigningProfile.TEST_128F)


@pytest.fixture(scope="session")
def pool_128s() -> ValidatorPool:
    return make_pool(SigningProfile.PRODUCTION_128S, include_outsider=False)


@pytest.fixture(scope="session")
def chain_128f(
    pool_128f: ValidatorPool,
) -> tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]]:
    return build_signed_chain(pool_128f, num_blocks=3, signer_indices_per_block=((0, 1), (1, 2), (0, 2)))


@pytest.fixture(scope="session")
def golden_chain_128s(
    pool_128s: ValidatorPool,
) -> tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]]:
    """Fixed 3-block chain signed with production SLH-DSA-SHAKE-128s (6 signatures total)."""
    return build_signed_chain(pool_128s, num_blocks=3, signer_indices_per_block=((0, 1), (1, 2), (0, 2)))


@pytest.fixture(scope="session")
def delegate_128f() -> ValidatorIdentity:
    return make_validator("delegate-1", SUITE_SLH_DSA_128F)

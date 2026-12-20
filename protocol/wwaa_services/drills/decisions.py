"""RT4. Exercise observation equivocation on an isolated, signed fixture ledger.

Each invocation owns its in-memory journal, ephemeral delegates and validator
keys. Nothing in this module connects to a participant or a deployed sequencer.
"""

from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace
from typing import Any

from wwaa_core.canonical import format_hex
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import generate_sig_keypair, sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.vouch.bond import LOSS_UNIT
from wwaa_core.vouch.holds import carry_buffer, carry_lien, open_hold
from wwaa_core.wwap import (
    AccountSnapshot,
    MemoryNonceStore,
    acceptance,
    acceptance_binds,
    attach_signature,
    observation,
    pin,
    prepare_signed_context,
    quote,
    unsigned_envelope,
    verify_cosigned,
    verify_envelope,
)
from wwaa_ledger.checkpoint import build_checkpoint, finalize_checkpoint
from wwaa_ledger.evidence import (
    SignedStatement,
    build_equivocation_evidence,
)
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile, build_validator_set, create_validator_vote
from wwaa_ledger.state import substate_digests
from wwaa_ledger.txtypes import PAYLOAD_TYPE, ZERO_POSTING_OPS, LedgerOp

from wwaa_services.ledger_node.sequencer import translation
from wwaa_services.watchtower import capture_decision, verify_observation_pair

UNIT = {"asset_id": FIXTURE_ASSET_ID, "exponent": FIXTURE_ASSET_EXPONENT}
SLOT = "poc:s1"


def require(ok: bool, detail: str) -> None:
    if not ok:
        raise ValueError(detail)


def reference(label: str) -> str:
    return digest_text(digest("wwaa-poc/v1/ledger.ref", label.encode("ascii")))


def record_id(kind: str, body: dict[str, Any]) -> str:
    return digest_text(record_digest(kind, body))


class Actor:
    """A disposable test identity with an attested public-key snapshot."""

    def __init__(self, name: str, *, suite: str = SUITE_SLH_DSA_128F):
        self.name = name
        pair = generate_sig_keypair(suite)
        self._secret = pair.secret_key
        self.key = validate("key", {
            "schema": "wwaa-poc/key/1", "suite_id": suite, "public_key": format_hex(pair.public_key),
        })
        self.key_id = record_id("key", self.key)
        keyset = validate("keyset", {
            "schema": "wwaa-poc/keyset/1", "account_id": name, "policy_epoch": "1",
            "delegate_key_ids": [self.key_id], "adjudicator_key_ids": [], "kem_key_id": None,
            "cold_root_key_id": reference(name + "-cold"),
        })
        policy = validate("account.policy_state", {
            "schema": "wwaa-poc/account.policy_state/1", "account_id": name, "policy_epoch": "1",
            "keyset_commitment": record_id("keyset", keyset), "active_policy_root": reference(name + "-policy"),
            "predecessor_update_digest": None, "checkpoint_digest": reference("isolated-fixture"),
        })
        self.snapshot = AccountSnapshot(policy_state=policy, keyset=keyset, keys={self.key_id: self.key})
        self._nonces = MemoryNonceStore()
        self._observations: dict[tuple[str, str], dict] = {}

    def observe_once(self, env: dict[str, Any], operation: str) -> dict:
        statement = env["payload"]
        coordinate = (statement["term_cid"], statement["observation_slot"])
        if coordinate not in self._observations:
            self._observations[coordinate] = self.signed(env, operation)
        recorded = self._observations[coordinate]
        if recorded["payload"] != statement:
            raise ValueError(ReasonCode.COORDINATE_ALREADY_SIGNED)
        return recorded["att"][0]

    def sign(self, suite: str, message: bytes) -> bytes:
        return sign(suite, self._secret, message)

    def signed(self, env: dict[str, Any], operation: str, epoch: int = 0) -> dict[str, Any]:
        material = prepare_signed_context(
            suite_id=self.key["suite_id"], execution_domain_digest=reference("isolated-fixture"),
            account_id=self.name, authority_id=self.name, policy_epoch=1,
            keyset_commitment=self.snapshot.policy_state["keyset_commitment"], audience=LEDGER_PRINCIPAL,
            operation_id=operation, nonce=secrets.token_bytes(16), not_before=epoch, expires_at=epoch + 1,
            payload_type=env["type"], payload=env["payload"],
        )
        signed = attach_signature(
            env, material, key_id=self.key_id, signature=self.sign(self.key["suite_id"], material.canonical_bytes),
        )
        verified = verify_envelope(
            signed, snapshot=self.snapshot, audience=LEDGER_PRINCIPAL, ledger_epoch=epoch, nonce_store=self._nonces,
        )
        require(verified.decision is Decision.ALLOW, "delegate signature rejected")
        return signed


class FixtureLedger:
    """Use the journal's own handlers, balance checks and checkpoint quorum."""

    def __init__(self, profile: SigningProfile):
        self.journal = Journal.open(ledger_principal=LEDGER_PRINCIPAL)
        self.profile = profile
        self.validators = [Actor(f"validator-{i}", suite=profile.suite_id) for i in range(1, 4)]
        self.height = -1
        self.checkpoint = None
        self._current = []
        self._history = []

    def close(self):
        self.journal.close()

    def apply(self, tx: str, op: str, fields: dict, supplement=None, *, signer=LEDGER_PRINCIPAL):
        code = LedgerOp(op)
        payload_type = PAYLOAD_TYPE[code]
        money = {} if code in ZERO_POSTING_OPS else UNIT
        body = validate(payload_type, {"schema": f"wwaa-poc/{payload_type}/1", **money, **fields})
        header = {
            "schema": "wwaa-poc/ledger.transaction/1", "op": op, "tx_id": tx, "idem_key": tx,
            "principal_id": signer, "payload_digest": record_id(payload_type, body), "reversal_of": None,
            "decision_ref": fields.get("decision_digest", fields.get("decision_record_digest")), "postings": [],
        }
        result = self.journal.apply(header, body, supplement)
        if not result.replayed:
            self._current.append({**header, "postings": list(result.postings)})
        return result

    def advance(self, hours: int):
        start = self.journal.clock()
        for i in range(start, start + hours):
            self.apply(f"tick-{i}", "CLOCK_ADVANCE", {"from_epoch": str(i), "to_epoch": str(i + 1)})

    def issue(self, account: str, amount: int):
        self.apply("seed-" + account, "ISSUE_FIXTURE", {
            "beneficiary_account": "spendable:" + account, "amount": str(amount),
        })

    def seal_replayed(self, genesis, prior: Journal, previous_meta, meta, envelopes, transactions):
        """Each voter reproduces the proposed block from its own copy of the previous state."""
        require(self.checkpoint is not None and not self._current, "expected a fresh block")
        self._current.extend(transactions)

        def verify(roots):
            with translation.clone_journal_in_memory(prior) as replica:
                replica_meta = previous_meta.clone()
                translation.execute_verified_envelopes(
                    genesis=genesis, journal=replica, meta=replica_meta, envelopes=envelopes,
                    proposed_txs=self._current, checkpoint_anchor=self.checkpoint,
                )
                require(translation.replica_substates(replica, replica_meta) == roots, "replica state mismatch")

        self.seal(verify, meta=meta)

    def seal(self, verify_replica=None, *, meta=None):
        self.journal.verify()
        keys = {v.key_id: v.key for v in self.validators}
        validators = build_validator_set(list(keys.values()), threshold=2)
        domain = reference("isolated-fixture")
        roots = translation.replica_substates(self.journal, meta) if meta else substate_digests(self.journal)
        proposal = build_checkpoint(
            height=self.height + 1, previous_checkpoint_digest=self.checkpoint, block_transactions=self._current,
            substate_roots=roots, validator_set=validators, epoch=self.journal.clock(),
            issued_at=self.journal.clock(), prior_events=self._history,
        )
        # Keep every journal replay on its owning thread. No voter signs until
        # all replicas agree. Only independent keys and the proposal go to workers.
        if verify_replica is not None:
            for _ in self.validators:
                verify_replica(roots)

        def vote(validator: Actor):
            return create_validator_vote(
                proposal.body, validator_id=validator.name, key_record=validator.key, sign_fn=validator.sign,
                execution_domain_digest=domain, signing_profile=self.profile,
            )

        with ThreadPoolExecutor(max_workers=len(self.validators)) as pool:
            votes = list(pool.map(vote, self.validators))
        block = finalize_checkpoint(
            proposal, votes, validator_set=validators, key_records=keys,
            expected_execution_domain_digest=domain, signing_profile=self.profile,
        )
        self.height += 1
        self.checkpoint = block.body_digest
        self._history.extend(self._current)
        self._current.clear()


def open_contract(
    book: FixtureLedger, buyer: Actor, seller: Actor, hold_id: str, principal: int, limit: int, cover: int,
) -> str:
    """Issue exactly the lock and bond, bind the buyer's acceptance and open the hold."""
    lock = open_hold(principal, 0, limit, default="release").payer_lock
    book.issue(buyer.name, lock)
    book.issue(seller.name, cover)
    bond = "bond_free:" + seller.name
    terms = validate("bond.terms", {
        "schema": "wwaa-poc/bond.terms/1", **UNIT, "duty": "ONE_STATEMENT_PER_COORDINATE",
        "schedule": "QUADRATIC", "base_amount": str(LOSS_UNIT), "cap_amount": str(4 * LOSS_UNIT),
        "claimant": buyer.name, "response_window_epochs": "1", "appeal": "RECORDED_NO_PROCESS",
    })
    bond_ref = record_id("bond.terms", terms)
    book.apply("post-cover", "BOND_POST", {
        "bond_terms_digest": bond_ref, "payer_account": "spendable:" + seller.name,
        "bond_account": bond, "amount": str(cover),
    }, {
        "claimant_account": "spendable:" + terms["claimant"], "response_window_epochs": terms["response_window_epochs"],
        "loss_unit": terms["base_amount"], "cap_amount": terms["cap_amount"],
    }, signer=seller.name)
    contract = pin({
        "hash_suite": "shake256-512", **UNIT, "price": str(principal), "fees": [],
        "holds": [{"hold_id": hold_id, "amount": str(principal), "max_hold_epochs": str(limit),
                   "release_rule_digest": reference("release"), "settle_slot": SLOT, "default_action": "release"}],
        "completion_predicate_digest": reference("service"), "dispute_policy_digest": reference("dispute"),
        "rights_dependencies": [], "observation_slots": [SLOT], "bond_ref": bond_ref,
    }, {"schema": "wwaa-poc/app_terms/1", "app_schema_cid": reference("service-schema"), "body": {"id": hold_id}})
    offer = seller.signed(quote(
        lines=[{"line_id": hold_id, "label": "poc:service", "amount": str(principal)}], total=principal,
        amount_breakdown_digest=record_id("terms", contract.terms), term_cid=contract.term_cid, expires_at=limit,
    ), "quote")
    accepted = buyer.signed(acceptance(
        term_cid=contract.term_cid, quote_payload=offer["payload"], max_total=principal,
    ), "accept")
    require(acceptance_binds(accepted["payload"], offer["payload"], contract.term_cid), "quote mismatch")
    book.apply("open", "HOLD_OPEN", {
        "hold_id": hold_id, "term_cid": contract.term_cid, "dispatch_digest": record_id("wwap.envelope", accepted),
        "payer_account": "spendable:" + buyer.name, "hold_account": "hold:" + hold_id,
        "amount": str(principal), "max_hold_epochs": str(limit),
    }, {"bond_account": bond, "default_action": "release"}, signer=buyer.name)
    return contract.term_cid


def _proof(buyer: Actor, seller: Actor, cid: str) -> tuple[dict, dict, dict, ReasonCode]:
    def statement(tag):
        env = observation(
            subject_ref=cid, role="poc:observer", kind="poc:service", observation_slot=SLOT,
            observed_at=0, measurements_digest=reference(tag),
        )
        env["payload"]["term_cid"] = cid
        return env

    a, b = statement("incomplete"), statement("complete")
    seller_a = seller.signed(a, "seller-first")["att"][0]
    buyer_a = buyer.observe_once(a, "buyer-first")
    cosigned = validate("obs.cosigned", {
        "schema": "wwaa-poc/obs.cosigned/1", "statement": a["payload"], "att": [seller_a, buyer_a],
    })
    report = verify_cosigned(
        cosigned, slot=SLOT, expected_key_ids=(seller.key_id, buyer.key_id),
        keys={seller.key_id: seller.key, buyer.key_id: buyer.key}, ledger_epoch=0,
        verifier_id=LEDGER_PRINCIPAL, nonce_store=MemoryNonceStore(),
    )
    require(report.ok, "co-signed first observation invalid")
    try:
        buyer.observe_once(b, "buyer-second")
    except ValueError as exc:
        require(exc.args == (ReasonCode.COORDINATE_ALREADY_SIGNED,), "unexpected signing refusal")
    else:
        raise ValueError("honest delegate signed two bodies")

    # The adversary controls its own throwaway key and signs outside the honest guard.
    seller_b = seller.signed(b, "seller-second")["att"][0]
    first = SignedStatement(seller_a, a["payload"])
    second = SignedStatement(seller_b, b["payload"])
    denial = capture_decision(first, second, seller.key)
    require(denial == ReasonCode.EVIDENCE_EQUIVOCATED, "second statement did not stop capture")
    evidence = build_equivocation_evidence(a["payload"], seller_a, b["payload"], seller_b, seller.key)
    lone = verify_observation_pair(evidence, seller.key, first.body, None)
    require(lone.reason_code == ReasonCode.NOT_MECHANICAL, "one statement proved equivocation")
    signature = bytearray.fromhex(seller_b["sig"])
    signature[0] ^= 1
    forged = {**evidence, "second_signature": {**seller_b, "sig": signature.hex()}}
    invalid = verify_observation_pair(forged, seller.key, first.body, second.body)
    require(invalid.reason_code == ReasonCode.EVIDENCE_SIGNATURE_INVALID, "forged statement accepted")
    return evidence, a["payload"], b["payload"], denial


def _run(cover: int, profile: SigningProfile) -> tuple[dict, ReasonCode]:
    with closing(FixtureLedger(profile)) as book:
        seller, buyer, witness = Actor("rhost"), Actor("rguest"), Actor("watchtower")
        # The directory contains only this run's ephemeral keys and domain.
        genesis = SimpleNamespace(
            ledger=SimpleNamespace(issuer=LEDGER_PRINCIPAL, execution_domain_digest=reference("isolated-fixture"), **UNIT),
            validators=SimpleNamespace(signing_profile=profile),
        )
        initial = translation.ReplicaMetadata()
        for actor in (buyer, seller, witness):
            initial.account_policy_states[actor.name] = actor.snapshot.policy_state
            initial.account_keysets[actor.name] = actor.snapshot.keyset
            initial.account_keys[actor.name] = actor.snapshot.keys
        cid = open_contract(book, buyer, seller, "rogue", LOSS_UNIT, 168, cover)
        book.seal(meta=initial)
        journal = book.journal
        original = journal.hold("rogue")
        count = journal.transaction_count()
        evidence, first, second, denial = _proof(buyer, seller, cid)
        require(journal.transaction_count() == count, "capture moved funds")
        proof = verify_observation_pair(evidence, seller.key, first, second)
        require(proof.is_equivocation and proof.reason_code == ReasonCode.EQUIVOCATION_PROVEN,
                "watchtower could not reproduce finding")

        # The witness submits only the evidence. The sequencer derives both
        # transactions, their identifiers and the reserve from the posted bond.
        inline = {**evidence, "first_statement": first, "second_statement": second}
        submission = witness.signed(unsigned_envelope("equivocation.evidence", inline), "report")
        finding_meta = initial.clone()
        with translation.clone_journal_in_memory(journal) as prior:
            plan = translation.verify_and_plan_envelope(
                submission, genesis=genesis, journal=journal, meta=finding_meta,
            )
            transactions = []
            for tx in plan.transactions:
                result = journal.apply(tx.tx_header, tx.payload, tx.supplement)
                require(not result.replayed, "unexpected duplicate finding")
                wire = translation.build_wire_tx(tx.tx_header, result)
                finding_meta.append_history_leaf(wire)
                transactions.append(wire)
            require([t["op"] for t in transactions] == ["DECISION_RECORD", "BOND_FREEZE"],
                    "missing decision or premature forfeiture")
            book.seal_replayed(genesis, prior, initial, finding_meta, [submission], transactions)
        frozen_at = book.height
        bond = journal.bond("bond_free:rhost")
        require(bond.freeze_decision == transactions[0]["decision_ref"] and bond.frozen_booked > 0,
                "freeze is not bound to the recorded finding")
        require(journal.account(bond.claimant_account).booked == 0, "premature restitution")

        # Run the same due-payment logic as the clock endpoint. Offering the
        # resulting slash to the pre-clock state must fail with no new postings.
        terminal_meta = finding_meta.clone()
        with translation.clone_journal_in_memory(journal) as frozen:
            planned, wires, _, markers = translation.plan_and_apply_clock_advance(
                journal, terminal_meta, hours=bond.response_window, idempotency_key="response", genesis=genesis,
            )
            slash, = (tx for tx in planned if tx.tx_header["op"] == "BOND_SLASH")
            before = frozen.posting_count()
            try:
                frozen.apply(slash.tx_header, slash.payload, slash.supplement)
            except JournalError as exc:
                require("response window" in str(exc) and before == frozen.posting_count(),
                        "unexpected early forfeiture behavior")
            else:
                raise ValueError("forfeiture bypassed the response window")
            book.seal_replayed(genesis, frozen, finding_meta, terminal_meta, markers, wires)

        count = journal.posting_count()
        replay = journal.apply(slash.tx_header, slash.payload, slash.supplement)
        require(replay.replayed and journal.posting_count() == count, "duplicate restitution")
        claim = int(slash.payload["amount"])
        paid, shortfall = replay.effects["restitution"], replay.effects["shortfall"]
        require(journal.account(bond.claimant_account).booked == paid, "claimant balance mismatch")
        require(journal.hold("rogue") == original, "capture or forfeiture touched the hold or lien")
        require(paid + shortfall == claim, "forfeiture does not reconcile")
        require(book.height > frozen_at, "forfeiture was not in a later block")
        return {
            "paid": paid, "shortfall": shortfall, "scheduled": claim, "lien": original.lien_booked,
            "replay_postings": journal.posting_count() - count, "freeze_height": frozen_at,
            "reserved": bond.frozen_booked, "slash_height": book.height, "checkpoint": book.checkpoint,
            "signing_profile": profile.value,
        }, denial


def check(*, profile: SigningProfile = SigningProfile.PRODUCTION_128S) -> dict:
    """Run the rogue seller and reduced-cover controls on independent journals."""
    try:
        main, denial = _run(150_000_000, profile)
        # Specify 70 KNC of *live free* cover at the end of the response window.
        limited = 70_000_000
        control, _ = _run(limited + carry_buffer(limited, 0, 1) + carry_lien(LOSS_UNIT, 0, 168), profile)
        require(main["paid"] == LOSS_UNIT and main["shortfall"] == 0, "full forfeiture failed")
        require(control["paid"] == limited and control["shortfall"] == LOSS_UNIT - limited, "shortfall mismatch")
        return {
            "status": "passed", "verdict": "DENY", "reason_codes": [denial.value],
            "rejecting_component": "watchtower",
            "observed_outcome": (
                f"Capture denied. The buyer received {main['paid']:,} units. The reduced-cover control paid "
                f"{control['paid']:,} and recorded a {control['shortfall']:,} shortfall. Replay paid nothing. "
                f"Isolated checkpoints use {profile.value}."
            ),
            "block_height": main["slash_height"], "ledger_journal_ref": main["checkpoint"],
            "metrics": {"full": main, "limited": control},
        }
    except (ValueError, JournalError, ArithmeticError, translation.TranslationRejected) as exc:
        return {"status": "failed", "verdict": "INDETERMINATE", "reason_codes": [],
                "observed_outcome": f"Observation drill failed ({type(exc).__name__})."}

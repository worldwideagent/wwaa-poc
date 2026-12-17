# Independent review 1: the ledger service

Date: 2026-12-17. Scope: `protocol/wwaa_services/ledger_node/` as first merged, with the
libraries it calls in `protocol/wwaa_ledger/` and `protocol/wwaa_core/`.

Method: four read-only reviewers, one per dimension (finality and quorum; authorisation of
operations; validator anti-equivocation and key custody; journal integrity and atomicity). Each
finding was then given to a second reviewer whose task was to refute it by reading the code.
No tests were run by the reviewers. Verdicts: CONFIRMED (the path was followed and the wrong
outcome occurs), PLAUSIBLE (the defect is in the code; reachability was not established).
None of the 26 findings was refuted. Several describe the same defect from two dimensions;
they are kept as reported and grouped in the table.

The service had passed its own 12 tests with real signatures when it was merged. This review is
the reason those tests are not treated as sufficient. The rules that follow from the findings
are ruling 12 in `docs/design/RULINGS.md`; the fixes and their regression tests are tracked
against the finding numbers below.

| # | Severity | Verdict | Where | Finding |
|---|---|---|---|---|
| 1 | critical | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:990` | Any enrolled account can release or unfreeze another account's bond cover (no ownership check on direct ledger payloads) |
| 2 | critical | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:990` | Bond release / unfreeze / slash / sweep envelopes are applied verbatim for any enrolled signer |
| 3 | critical | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1056` | A co-signed observation is not bound to the hold or terms and can be reused to settle other holds |
| 4 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:342` | Validator and sequencer cannot restart on an existing data directory (journal schema re-executed on every open) |
| 5 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:342` | Sequencer and validators cannot restart on an existing data directory (journal schema re-executed on open) |
| 6 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:808` | Co-batched duplicate operation is silently replayed into the block; block finalises, then the store commit fails forever (permanent halt after finality) |
| 7 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:794` | Decision-relevant replica metadata is outside the state digest and evidence registrations never reach validators; a rights-fee settlement is refused by every validator and freezes the chain |
| 8 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1224` | HOLD_REFUND_BREACH is authorised by any recorded decision digest, unrelated to the hold or the signer |
| 9 | high | CONFIRMED | `protocol/wwaa_ledger/handlers/clock.py:29` | A hold's pinned default is never executed at its time limit; the clock is blocked instead, permanently for a settle-default hold without a co-signature |
| 10 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1224` | HOLD_REFUND_BREACH is accepted from any signer that cites any recorded decision digest |
| 11 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1360` | Equivocation evidence is verified without bodies: the slot is the signer's operation_id, the declared coordinate is unauthenticated, and one signature pair can be replayed as new findings |
| 12 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:794` | Royalty policy and use-receipt registrations never reach validators, so a settlement with a rights dependency can never finalise and the chain stops |
| 13 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1165` | Ruling 9's closing rules are not implemented: a default-settle hold cannot be closed at its limit without the payer's co-signature, a frozen slice can never be disposed, and the clock then halts |
| 14 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:792` | Royalty-policy / use-receipt evidence never reaches validators: an Act 2 settle is refused by all three and the chain halts for good |
| 15 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1938` | Validator re-execution of client.rebind takes the first keyset in the block, so a block with two policy operations is accepted by the sequencer and refused by every validator |
| 16 | medium | CONFIRMED | `protocol/wwaa_services/ledger_node/validator/service.py:502` | Validator final is committed to two databases non-atomically; an interruption between them leaves the validator permanently unable to apply that height |
| 17 | medium | PLAUSIBLE | `protocol/wwaa_services/ledger_node/validator/service.py:502` | Validator commits journal and head in two files without atomicity; re-execution is not idempotent, so a crash between them strands the replica |
| 18 | medium | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:1353` | await_finality=false operations are acknowledged ACCEPTED but held only in memory, never run on their own, and silently discarded on quorum failure or restart |
| 19 | medium | PLAUSIBLE | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1659` | client.rebind accepts an unsigned new_keyset that can replace the cold root and add arbitrary keys |
| 20 | medium | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/translation.py:904` | The ledger service enforces no mandate budget: HOLD_OPEN never carries a budget authority |
| 21 | medium | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:418` | A single validator can abort quorum collection (malformed 200 reply, or a validly signed vote bound to the wrong slot) although two honest validators are up |
| 22 | medium | CONFIRMED | `protocol/wwaa_services/ledger_node/validator/service.py:502` | Validator applies a final block to two SQLite files without atomicity; a crash in between can leave it permanently unable to advance while /healthz reports ok |
| 23 | low | PLAUSIBLE | `protocol/wwaa_services/ledger_node/validator/service.py:151` | Nothing ties a validator key to one genesis or to its own vote history; chain identity excludes genesis content |
| 24 | low | CONFIRMED | `protocol/wwaa_services/ledger_node/validator/keystore.py:81` | Keystore silently mints a new validator identity when the key file is absent, and silently repairs loose permissions instead of refusing |
| 25 | low | CONFIRMED | `protocol/wwaa_services/ledger_node/config.py:38` | Wildcard-bind refusal is a five-string denylist; equivalent spellings pass |
| 26 | low | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:433` | Quorum collection stops at the threshold, so no finalised block ever carries three signatures (the documented 3-of-3 display cannot occur) |

## 1. Any enrolled account can release or unfreeze another account's bond cover (no ownership check on direct ledger payloads)

Severity: critical. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:990`.

**Verifier's reasoning.**

Followed the whole path and found no guard. The route (contract.py:946) and submit_ledger_op (service.py:1265) do not restrict the envelope type. WwapEnvelope.type accepts any RECORD_TYPES entry (wwaa_core/types/commerce.py:708), and dst.py:105-120 registers ledger.payload.bond_release, bond_slash, bond_unfreeze and demurrage_sweep. _verify_inbound_wwap_envelope (translation.py:566-613) and wwap.verify_envelope (envelope.py:259-333) check only that the signer is an enrolled account with a valid delegate key, audience, validity window and fresh nonce. The direct_ops branch (translation.py:984-1012) sets principal_id = signer_id and copies the payload; signer_id is never compared with payload['bond_account']. apply.apply (wwaa_ledger/apply.py:196-299) never relates principal_id to an account. bond.apply_release (bond.py:137-155) checks the terms digest, that the payee is a spendable account, and amount <= free cover. apply_unfreeze (bond.py:202-240) checks only the freezing decision digest. The schema has no ownership trigger. Validators re-plan with the same function (translation.py:1971-2003), so the block gets signed. The bond terms digest is public: it is a key of genesis.initial_bond_terms and the bond_ref of any terms. No test in tests/protocol/ledger_service submits these envelope types. Single malicious request from an enrolled account, so critical stands.

**Shortest scenario.**

1. After genesis, bond_free:alex holds Alex's cover and its terms digest D is in genesis.json. 2. Sam's delegate key signs a wwap.envelope of type ledger.payload.bond_release with payload {bond_terms_digest: D, bond_account: 'bond_free:alex', payee_account: 'spendable:sam', amount: <= live free cover}, audience = ledger issuer, fresh nonce. 3. POST /ledger/v1/ops. verify_and_plan_envelope plans BOND_RELEASE with principal 'sam'; apply_release debits bond_free:alex and credits spendable:sam; validators re-execute identically and sign; the block is final. Variant: the obligor of a frozen bond sends ledger.payload.bond_unfreeze citing the public decision digest for the full frozen amount. That clears freeze_decision (bond.py:236-238), so the later BOND_SLASH fails at bond.py:255.

**Smallest fix proposed.**

In verify_and_plan_envelope's direct_ops branch, authorise by signer before planning. For BOND_RELEASE require payload['bond_account'] == f'bond_free:{signer_id}'. Do not admit BOND_UNFREEZE from an account envelope at all. Admit BOND_SLASH only from the bond's claimant or the ledger authority. Simplest: remove the four types from direct_ops until each has such a rule.

## 2. Bond release / unfreeze / slash / sweep envelopes are applied verbatim for any enrolled signer

Severity: critical. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:990`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. No guard exists anywhere on the path.

- **Envelope admission:** `wwap.envelope.type` is `enum(RECORD_TYPES)` (wwaa_core/types/commerce.py:701), and wwaa_core/dst.py:106-111 lists `ledger.payload.bond_release`, `bond_slash`, `bond_unfreeze` and `demurrage_sweep`. `LedgerOpRequest` (ledger_node/contract.py:454) has no type allowlist.
- **Signer check:** `_verify_inbound_wwap_envelope` (translation.py:565-616) only proves the signer is an enrolled delegate of its own account.
- **Translation:** the direct-ops branch (translation.py:984-1012) copies the payload unchanged with `principal_id=signer_id` and `supplement=None`.
- **Handler:** `bond.apply_release` (wwaa_ledger/handlers/bond.py:137-157) checks only that the bond exists, the terms digest matches, the payee is a spendable account and the amount is positive and within free cover. `apply_unfreeze` (202-240) checks only the frozen account and that the cited decision is the freezing one.
- **Elsewhere:** apply.py never compares `principal_id` with the account owner. schema.sql has only append-only triggers and non-negativity checks. Validators run the same code, so they sign.

The design's threat model includes raw attackers with their own enrolled keys (ACT-WALK.md:81). No ledger-service test sends these envelope types, and LIMITATIONS_AND_RECONCILIATION.md does not list the gap.

The sweep and slash parts are benign: the amount is forced to the computed decay or scheduled loss and the payee to the claimant. The release and unfreeze parts are the defect.

**Shortest scenario.**

1. After genesis, `bond_free:alex` holds 150 KNC.
2. Sam signs one `wwap.envelope` of type `ledger.payload.bond_release` with `bond_terms_digest` = Alex's bond terms digest, `bond_account` = `bond_free:alex`, `payee_account` = `spendable:sam`, `amount` = `149000000`, and POSTs it to `/ledger/v1/ops`.
3. translation.py:990 plans BOND_RELEASE; bond.py:154-155 debits `bond_free:alex` and credits `spendable:sam`; validators re-execute identically. FINAL.

Variant: once a decision has frozen Alex's cover, Alex sends `ledger.payload.bond_unfreeze` for the full frozen amount citing that decision. bond.py:237-238 clears `freeze_decision`, so a later BOND_SLASH fails at bond.py:255, and Alex then releases the bond to `spendable:alex`.

**Smallest fix proposed.**

In the direct-ops branch of `verify_and_plan_envelope`:
- Stop admitting `ledger.payload.bond_unfreeze` from account signers.
- For `ledger.payload.bond_release`, require `payload["bond_account"] == f"bond_free:{signer_id}"` and `payload["payee_account"] == f"spendable:{signer_id}"`.
- Also refuse the release while the bond row has a `freeze_decision` or any open hold names it as `bond_account`.

## 3. A co-signed observation is not bound to the hold or terms and can be reused to settle other holds

Severity: critical. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1056`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. The HOLD_SETTLE branch (translation.py:1051-1085) makes only these checks:

- the signer is the pinned payee;
- `basis_digest` is a key in `meta.verified_observations`;
- the slot label is in the terms' `observation_slots`, and this is skipped entirely when the list is empty (`if declared_slots and ...`, line 1063);
- the two signer accounts equal the pinned payer and payee;
- the signatures re-verify, called without `ledger_epoch`, `check_audience` or `check_nonces` (1083-1085), so expiry is not rechecked.

Nothing binds the observation to the hold or its terms:

- `subject_ref` is never read. `VerifiedObservationRecord` (135-145) does not store it, and a grep for `subject_ref` in `wwaa_services` finds nothing.
- `wwaa_core/wwap/cosign.py` checks only the slot label and the signatures.
- The record is never removed from `meta.verified_observations`.
- schema.sql has no uniqueness on a basis digest.
- The handler's `_guard` (handlers/hold.py:65-80) lets the caller choose any terminal action before the limit.

The test passes `subject_ref=term_cid`, but no code compares it. Validators accept as well: the sequencer re-attaches the old observation envelope (line 1154) and they pre-register it without epoch or nonce checks (1851-1870).

This contradicts ruling 9 ("Nothing pays out on one party's word"). The cross-terms reuse is unambiguous. The same-terms reuse arises because the service has no per-hold binding at all.

**Shortest scenario.**

Following `test_act1_money_flow`:
1. At +72 h observation O1 (subject_ref = term_cid of T1) is registered and `act1-primary` is settled. Legitimate.
2. Alex signs `vouch.instruction` {hold_id `act1-secondary`, op `HOLD_SETTLE`, amount `100000000`, basis_digest = digest of O1}. Every check at 1051-1085 passes. FINAL: Alex takes the 100 KNC deposit that the story returns to Sam at +96 h.
3. Sam later opens any new terms T2 with Alex, with the same slot label or with `observation_slots: []` as in the linger test. Alex immediately sends `HOLD_SETTLE` for the new hold citing O1. FINAL on Alex's signature alone, while Sam's and Alex's policy epochs are unchanged.

**Smallest fix proposed.**

In the `HOLD_SETTLE` branch of `_plan_hold_instruction`:
- Require the observation statement's `subject_ref` to equal `hold_row.term_cid` (store `subject_ref` in `VerifiedObservationRecord`).
- Refuse when the pinned `observation_slots` is empty.
- Pass `ledger_epoch=journal.clock()` to the re-verification.

Preventing one observation from settling two holds under the same terms additionally needs a consumed-observation set in `ReplicaMetadata`, or a per-hold slot in the terms.

## 4. Validator and sequencer cannot restart on an existing data directory (journal schema re-executed on every open)

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:342`.

**Verifier's reasoning.**

Paths are relative to the repository root. No guard found. open_threadsafe_journal (translation.py:337-343) connects with isolation_level=None and calls connection.executescript(SCHEMA_SQL) unconditionally. protocol/wwaa_ledger/sql/schema.sql:17 is a plain CREATE TABLE ledger_clock, :22 a plain INSERT, and every later table, index and trigger is also created without IF NOT EXISTS. The validator opens its persistent file through it at validator/service.py:90, the sequencer at sequencer/service.py:141. Both constructors run outside the try block in __main__.py (:107 and :134), so the exception ends the process. Nothing removes the files: close() only closes, deploy/vol-init/volinit.py only chowns, Dockerfile.protocol has no wipe, and the data volumes are plain named local volumes. I did not start the services. I ran the schema script twice on one in-memory SQLite connection (no repo import) and the second run raised OperationalError 'table ledger_clock already exists'; reopening a file that already holds the schema is the same condition. The file gets the schema on the very first start, before any block, so the failure does not need a finalised chain. No test reopens a data directory: InProcessLedger always uses a fresh mkdtemp (core.py:107-109), the only base_dir= hit in tests is an unrelated dataclass field, and stop_validator only flips the transport. The authors clearly intended reopening: both side stores use CREATE TABLE IF NOT EXISTS (validator/store.py:19, sequencer/store.py:18) and SequencerService.start() is documented as 'idempotent if already persisted' (service.py:177-183), which is unreachable from a new process. One caveat on reach: the committed compose still runs the stub image for these services (deploy/compose.protocol.yml:488, intended image wwaa-poc/protocol:local), so this bites as soon as the real entry point is used. High stands: a plain stop/start without wiping volumes kills the sequencer and every validator; it fails closed, so not critical.

**Shortest scenario.**

1. Run `python -m wwaa_services.ledger_node validator` with data dir D; the constructor creates D/replica.sqlite3 containing the full schema (autocommit). 2. Stop the process. 3. Start it again with the same D: ValidatorService.__init__ -> open_threadsafe_journal -> executescript(SCHEMA_SQL) -> sqlite3.OperationalError 'table ledger_clock already exists'; the process exits before serving /healthz. The same happens to the sequencer on sequencer.sqlite3, which halts the whole ledger. No finalised block is needed.

**Smallest fix proposed.**

In open_threadsafe_journal (sequencer/translation.py), run SCHEMA_SQL only when the database is empty: check `SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger_clock'` and skip executescript when a row comes back. Add one test that builds InProcessLedger twice on the same base_dir.

## 5. Sequencer and validators cannot restart on an existing data directory (journal schema re-executed on open)

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:342`.

**Verifier's reasoning.**

open_threadsafe_journal (translation.py:337-343) runs executescript(SCHEMA_SQL) unconditionally. schema.sql:17 is a plain CREATE TABLE ledger_clock followed by an INSERT of the singleton row, with no IF NOT EXISTS anywhere in the file. SequencerService.__init__ (service.py:141) and ValidatorService.__init__ (validator/service.py:90) call it on a file path with no existence check, and __main__.py constructs the services directly. I reproduced it outside the repo with only sqlite3 and schema.sql: first open ok, second open on the same file raises 'OperationalError: table ledger_clock already exists'. The two metadata stores do use IF NOT EXISTS (sequencer/store.py:18, validator/store.py:19), so only the journal is affected. Nothing wipes the data volume: deploy/vol-init only chowns, and the compose file mounts named data volumes. docs/design/TOPOLOGY-FINDINGS.md treats 'down keeping volumes, then up' as a supported warm start. InProcessLedger uses a fresh mkdtemp and only flips a transport flag to 'stop' a validator (core.py:292-298), so no test reopens a directory. The code's own claims (start() 'idempotent if already persisted', durable vote store, frozen pending proposal retried) all presuppose a restart that cannot happen. Note: the compose file still runs the stub image for these services, so this bites when the real image is wired in or the service is run with a persistent WWAA_DATA_DIR.

**Shortest scenario.**

1. Run python -m wwaa_services.ledger_node validator (or sequencer) with a persistent WWAA_DATA_DIR; genesis finalises. 2. Stop and start the process (crash, warm restart, reboot). 3. The constructor calls open_threadsafe_journal on the existing replica.sqlite3 or sequencer.sqlite3; executescript raises OperationalError and the process exits before serving. The durable vote store, pending-proposal retry and catch-up are unreachable; recovery requires deleting state.

**Smallest fix proposed.**

In open_threadsafe_journal (and Journal.open, journal.py:274-279) run SCHEMA_SQL only on a new database, e.g. skip it when sqlite_master already has table ledger_clock. Add a test that closes and reopens a service on the same data_dir.

## 6. Co-batched duplicate operation is silently replayed into the block; block finalises, then the store commit fails forever (permanent halt after finality)

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:808`.

**Verifier's reasoning.**

Confirmed by reading every step; no guard found. _try_resolve_idempotent_locked (service.py:1198-1230) consults only the store, and the whole batch is filtered (lines 750-754) before any ticket is staged, so two tickets with one operation_id both reach staging. For a terms envelope re-signed with a fresh nonce, the border check passes; dispatch_digest = record_digest('wwap.envelope') excludes att (commerce.py:710, digest=False); tx_id, idem_key, payload and supplement are identical. apply.apply therefore returns _replay with replayed=True (apply.py:214-215) and does not raise. service.py:807-823 never inspects res.replayed and appends the same wire tx, history leaf and journal row. build_checkpoint (checkpoint.py:297-402) and ValidatorProposalRequest (contract.py:675-685) have no duplicate check. Validators replay the same way in _apply_and_verify_txs (translation.py:2034-2070), compute the same body and sign. After quorum, _deliver_final_to_all applies the block on the replicas and line 485 writes the sequencer journal. commit_finalized_block then does a plain INSERT into journal_index, whose tx_id is UNIQUE (store.py:57, 262-280): IntegrityError, rollback, exception. The pending proposal survives (clear_pending_proposal has no caller) and every later write re-enters _try_finalize_pending_locked (service.py:720, 1310) and fails identically. Only terms (HOLD_OPEN) and direct ops replay this way; a duplicate hold instruction is rejected as 'hold is not open'. The existing tests cover sequential replay and concurrent distinct operations, not this. The milder variant is also real: a byte-identical duplicate gets a stored REJECTED NONCE_REPLAY at line 834 that commit later overwrites with FINAL.

**Shortest scenario.**

Deterministic form: 1. POST /ledger/v1/ops {operation_id X, terms envelope E1, await_finality=false}, Idempotency-Key K -> ACCEPTED (deferred queue). 2. POST again with the same X and K and the same terms payload signed again with a fresh nonce (E2), await_finality=false -> ACCEPTED (nothing is stored yet, so no 409). 3. Any third write becomes leader; batch = [T1, T2, ...]. T2's HOLD_OPEN transactions replay and are appended twice. 4. Validators sign; block N is final on all replicas and in sequencer.sqlite3. 5. commit_finalized_block fails on journal_index.tx_id UNIQUE. No checkpoint N, no receipt, and every later write raises. Same result without await_finality=false if both requests land within the 150 ms linger.

**Smallest fix proposed.**

In _process_batch, reject or deduplicate within the batch: keep a set of operation_ids (and idempotency keys) already staged in this block and resolve a later ticket with the same id from the first one (409 if its body digest differs); and treat res.replayed == True after snap_j.apply (line 808) as a duplicate, never as a new block transaction.

## 7. Decision-relevant replica metadata is outside the state digest and evidence registrations never reach validators; a rights-fee settlement is refused by every validator and freezes the chain

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:794`.

**Verifier's reasoning.**

Confirmed. In _process_batch the zero-transaction branch (service.py:792-803) promotes snap_m into staged_meta and continues before block_envelopes.append (line 874); with no transactions in the batch the metadata is saved with no block at all (lines 1050-1053). So royalty_policy and rights.use_receipt registrations (translation.py:931-939) exist only in the sequencer's ReplicaMetadata. Validators build metadata from genesis plus proposal envelopes only (validator/service.py:150-155, translation.py:1816-2032), and from_genesis (translation.py:215-244) loads no royalty data. substate_digests (wwaa_ledger/state.py:163-173) hashes journal tables only, so the difference is invisible. For a hold whose pinned terms carry rights_dependencies, the sequencer's _plan_hold_instruction finds the policy and receipt (translation.py:1088-1117) and proposes with extra_envelopes containing only the observation (line 1154). Each validator's re-plan reaches translation.py:1104-1108 and raises ROYALTY_NO_UTILIZATION_EVENT, so accepted=false. _collect_quorum returns None, the proposal stays in pending_proposal, nothing ever clears it, and every later batch retries it first and returns 503 (service.py:717-745). tests/protocol/journal/test_story.py shows a weighted fee split applies at journal level, so the sequencer side does accept a well-formed policy. The ledger_service tests only register a royalty policy; none settles with rights_dependencies. The ReplicaMetadata docstring ('Both the sequencer and each validator maintain this structure') is therefore false for royalty_policies, use_receipts and the co-signature nonces. Severity kept at high: it is the normal Act 2 settlement, not Act 1, and the result is a permanent halt.

**Shortest scenario.**

1. Maya submits a royalty_policy envelope and a rights.use_receipt envelope -> ACCEPTED; stored only in sequencer_meta.sqlite3. 2. A payer opens a hold whose terms have rights_dependencies [{royalty_policy_digest, bom_revision_digest, fee}] -> final. 3. The co-signed observation is registered; the payee submits HOLD_SETTLE. 4. The sequencer plans it with supplement {fee, weights} and proposes with envelopes [observation, instruction]. 5. All three validators reject with ROYALTY_NO_UTILIZATION_EVENT. 6. The proposal stays pending forever; every op, policy update and clock advance returns 503.

**Smallest fix proposed.**

In _process_batch, carry zero-transaction envelopes in a block: append them to block_envelopes and cut a block even when block_planned_txs is empty. reexecute_proposal_transactions already consumes such envelopes (translation.py:1988-1989 and 2012-2028). Separately, clear a pending proposal that validators deterministically reject instead of retrying it forever.

## 8. HOLD_REFUND_BREACH is authorised by any recorded decision digest, unrelated to the hold or the signer

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1224`.

**Verifier's reasoning.**

Confirmed. translation.py:1223-1228 raises only when signer_id != pinned.payee_id AND journal.decision(basis_digest) is None. journal.decision (journal.py:384-390) returns just the epoch of any stored digest. The only producer of decisions is _plan_equivocation_evidence (translation.py:1340-1440), whose decision.record concerns a key's equivocation and a bond, never a hold. Nothing ties the digest to this hold, its payee or the signer, and the signer is not even required to be the payer. hold.apply_refund (hold.py:407-420) checks hold and payer account, the _guard (before the limit, no frozen slice) and the amount; it reads no principal. refund_on_breach (wwaa_core/vouch/holds.py:292-328) returns the full lock to the payer and takes the hold decay out of the payee's lien. Validators re-plan with the same code. The decision digest is public as decision_ref on the journal route. No ledger_service test exercises HOLD_REFUND_BREACH. Needs one decision record to exist (the documented bond-loss story creates one), then a single request; high is right.

**Shortest scenario.**

1. Any equivocation evidence is finalised, recording decision digest X (visible on GET /ledger/v1/journal). 2. Sam, the payer of open hold H (or any enrolled account), signs vouch.instruction {hold_id: H, op: HOLD_REFUND_BREACH, amount: principal, basis_digest: X} before H's limit, with no frozen slice. 3. journal.decision(X) is not None, so the check passes; apply_refund closes H as refunded. Sam gets principal plus carry back, Alex's lien loses the hold decay, and Alex is never paid, though Alex admitted nothing and X has nothing to do with H.

**Smallest fix proposed.**

In _plan_hold_instruction's HOLD_REFUND_BREACH branch require signer_id == pinned.payee_id (payee admission). Drop the bare journal.decision alternative until a decision record exists that names the hold; if kept, require both that the decision names this hold or payee and that the signer is pinned.payer_id.

## 9. A hold's pinned default is never executed at its time limit; the clock is blocked instead, permanently for a settle-default hold without a co-signature

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_ledger/handlers/clock.py:29`.

**Verifier's reasoning.**

Confirmed. PLAN.md:245-246, RULINGS.md ruling 9 (line 182) and ARCHITECTURE.md:89 all say the pinned default executes at the time limit. The only code touching the limit is the refusal: apply_clock raises ClockRejected while journal.due_holds() is non-empty (clock.py:28-33, journal.py:441-450), and its own docstring says the default 'has to run as its own operation'. Nothing in sequencer/service.py or translation.py plans that operation; grep finds due_holds only in clock.py and journal.py. For a release-default hold a party can still submit HOLD_RELEASE by hand (translation.py:1160-1175). For a settle-default hold nothing can close it at the limit without the payer: HOLD_SETTLE always needs a co-signed observation signed by both parties (translation.py:1056-1071, no limit exception); HOLD_RELEASE and HOLD_REFUND_BREACH are refused by _guard (hold.py:73-80); a payer release is PRINCIPAL_MISMATCH; a dispute freeze does not help (settle still needs the co-signature, HOLD_DISPOSE has no route) and due_holds still counts the hold. A multi-hour advance that would cross the limit is refused whole (service.py:985-1017). Act 1's primary hold is exactly this shape (settle default, limit 168). I raised the severity from medium: the claimed property is absent altogether, and one uncooperative or malicious payer (one terms request, then inaction) stops ledger time for every account permanently, with the payer's lock and the payee's lien frozen; that is not an edge case with limited effect.

**Shortest scenario.**

1. Sam opens terms with one hold whose release_rule_digest is the settle marker and max_hold_epochs '1' (or the Act 1 primary hold, limit 168), then never co-signs an observation. 2. The clock reaches the limit epoch. 3. POST /demo/v1/clock/advance -> 409 'hold ... is at its time limit; the pinned default is settle', on every attempt. 4. Alex's HOLD_SETTLE -> REJECTED COSIGN_MISSING; Alex's HOLD_RELEASE -> 'at the time limit only the pinned default runs'; Sam's release -> PRINCIPAL_MISMATCH; refund -> refused. The hold never closes and the epoch never advances again for anyone.

**Smallest fix proposed.**

Run the default in the ledger. In the clock branch of _process_batch (plan_clock_advance), before a CLOCK_ADVANCE that due_holds would refuse, plan the pinned default for each due hold as a ledger-principal transaction (HOLD_RELEASE or HOLD_SETTLE to the pinned payee), and derive the same transactions in reexecute_proposal_transactions. Minimal alternative: in _plan_hold_instruction accept the pinned payee's HOLD_SETTLE without a co-signed observation when journal.clock() == hold_row.limit_epoch and default_action == 'settle'.

## 10. HOLD_REFUND_BREACH is accepted from any signer that cites any recorded decision digest

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1224`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. The only authorisation check is translation.py:1224: reject when `signer_id != pinned.payee_id and journal.decision(basis_digest) is None`.

- `Journal.decision` (wwaa_ledger/journal.py:384-390) returns the epoch of any row in `decisions`, with no subject, hold or terms.
- The signer is never compared with the pinned payer.
- The handler `apply_refund` (handlers/hold.py:407-421) checks only the hold and payer accounts, the amount, and `_guard` (before the limit, no frozen slice).
- `refund_on_breach` (wwaa_core/vouch/holds.py:283-316) pays the payer `live + hold_decay` and returns only `lien_live - hold_decay` to the payee's bond.

Decision digests are public, as `decision_ref` on the DECISION_RECORD and BOND_FREEZE transactions. The design's own RT5 line says "Both parties sign the breach" (ACT-WALK.md:134); nothing documents a decision-only path. No ledger-service test covers `HOLD_REFUND_BREACH`.

The precondition is that some decision record exists. That happens only after an equivocation finding (Act 4.4), so high rather than critical is right.

**Shortest scenario.**

1. Any DECISION_RECORD is final (for example the Act 4.4 finding); its digest D is read from the journal.
2. Sam has an open hold with Alex, before its limit and with no frozen slice, for a stay already delivered.
3. Sam, or any other enrolled account, signs `vouch.instruction` {hold_id, op `HOLD_REFUND_BREACH`, amount = principal, basis_digest = D}.
4. Line 1224 passes because the decision exists. FINAL: the hold is `refunded`, Sam recovers the whole original lock, Alex's lien pays the hold decay, and Alex receives nothing.

**Smallest fix proposed.**

In the `HOLD_REFUND_BREACH` branch of `_plan_hold_instruction`, require `signer_id == pinned.payee_id` (payee admission) and drop the `journal.decision(...)` alternative.

If a decision-based refund is wanted, restrict it to `signer_id == pinned.payer_id` and a decision whose recorded subject is `pinned.payee_id`; this needs the decision's subject stored.

## 11. Equivocation evidence is verified without bodies: the slot is the signer's operation_id, the declared coordinate is unauthenticated, and one signature pair can be replayed as new findings

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1360`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. translation.py:1360 calls `verify_equivocation_evidence(payload, key_rec)` with no bodies.

- **Slot:** with no body, `_parse_statement` takes the slot from the signed context: execution domain, `authority_id`, purpose, `operation_id` (wwaa_ledger/evidence.py:517-518).
- **Declared coordinate:** the comparison with the evidence's `subject_ref`, `role` and `kind` runs only `if body is not None` (evidence.py:433-450), so it is skipped. `observation_slot` is never compared.
- **Payload type:** the schema check `_require_slot_sigs` (wwaa_core/types/ledger.py:1036-1062) checks only suite, purpose `WWAP_ENVELOPE` and `payload_digest == body_digest`. The payloads need not be observations.

What is proven is "same operation_id, different payload digest", not the PLAN's "different bodies at one declared slot".

**Replay.** The decision digest is derived from `record_digest("equivocation.evidence", payload)` (translation.py:1369-1386), which includes the unauthenticated fields and the first/second order. `apply_decision` refuses only an identical digest (handlers/decision.py:20-22).

One correction to the reviewer: a replay is refused while cover is still frozen (handlers/bond.py:172-173). It succeeds once per slash or unfreeze cycle. With the seeded 150 KNC bond, two cycles empty it, because the second scheduled loss is 400 KNC.

The false positive needs the bonded key to have signed two payloads under one `operation_id`; an attacker cannot forge that. The miss and the replay need nothing unusual. No ledger-service test sends this envelope type; tests/protocol/chain/test_evidence.py exercises the library with bodies.

**Shortest scenario.**

**Replay**
1. Genuine evidence E (two blocks by Alex's key, same `ctx.operation_id`, different `payload_digest`) finalises DECISION_RECORD d1 and a BOND_FREEZE of 100 KNC.
2. One epoch later BOND_SLASH forfeits it and clears `freeze_decision`.
3. Any enrolled account resubmits the same two signature blocks with first and second swapped, or a different `subject_ref`/`role`/`kind`/`observation_slot`. The evidence digest is new, so d2 and a second freeze finalise.
4. The next BOND_SLASH (scheduled 400 KNC) takes the rest of the cover.

**Miss**
Alex signs two contradictory `obs.statement` bodies for the same subject, role, kind and slot under two different `ctx.operation_id` values. evidence.py:169 returns NOT_MECHANICAL; no decision and no freeze.

**Smallest fix proposed.**

In `_plan_equivocation_evidence`:
- Require the two `obs.statement` bodies (carried with the request or taken from registered envelopes) and pass them as `first_body` and `second_body`, so `_bind_body_slot` and the declared-coordinate check run.
- Key the finding on (`key_id`, unordered pair of body digests) and refuse a pair already recorded, tracked in `ReplicaMetadata`.

## 12. Royalty policy and use-receipt registrations never reach validators, so a settlement with a rights dependency can never finalise and the chain stops

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:794`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run.

**Sequencer side**
- For a zero-transaction plan, `_process_batch` promotes `snap_m` and `continue`s at service.py:792-803, before the `block_envelopes.append` at line 874.
- With no other transactions it saves the metadata and returns with no block (1050-1064).
- `royalty_policy` and `rights.use_receipt` are registered only in `meta` (translation.py:939-947), and `ReplicaMetadata.from_genesis` does not seed them.

**Validator side**
- Validators build `meta` only through `reexecute_proposal_transactions` over `proposal.envelopes`. That function can consume zero-transaction envelopes (translation.py:1978-1979 and 2005-2021), but the sequencer never sends them.
- `_plan_hold_instruction` returns only the observation envelope in `extra_envelopes` (line 1154).
- For terms with `rights_dependencies`, the validator finds `policy is None` and raises `ROYALTY_NO_UTILIZATION_EVENT` (1104-1108). All three validators refuse.

**No recovery**
- `_propose_to_one` returns None on a refusal and `_collect_quorum` returns None.
- The proposal stays in `pending_proposal`; `clear_pending_proposal` (sequencer/store.py:221) is never called.
- Every later batch retries that block first and answers 503 (service.py:717-745). The row is persisted, so a restart does not clear it.

Ruling 11's evidence list on the operation request is not implemented: `LedgerOpRequest` has no such field. No ledger-service test uses `rights_dependencies`; the only `royalty_policy` test asserts ACCEPTED.

The failure is closed (no money moves), so high rather than critical. It does occur in the normal Act 2 flow with no fault injected.

**Shortest scenario.**

1. Maya registers `royalty_policy` and `rights.use_receipt` on `/ledger/v1/ops`. Both return ACCEPTED, recorded in sequencer metadata only.
2. Sam opens terms whose `rights_dependencies` name that policy. FINAL.
3. The co-signed observation is registered, and Alex sends `HOLD_SETTLE`.
4. The sequencer plans the fee split and proposes a block with envelopes [observation, settle].
5. Each validator raises `ROYALTY_NO_UTILIZATION_EVENT` at translation.py:1104 and refuses.
6. No quorum. The pending proposal is retried forever, and every later operation and clock advance returns 503, including after a restart.

**Smallest fix proposed.**

- Keep the carrier envelope with each registered `royalty_policy` and `rights.use_receipt` in `ReplicaMetadata`.
- Have the `HOLD_SETTLE` branch of `_plan_hold_instruction` return them in `extra_envelopes` beside the observation.
- Pre-register them in `reexecute_proposal_transactions` with the signature checked but no nonce consumed, as is done for observations.

Alternatively, cut a block for these envelopes in `_process_batch` instead of the `continue` at service.py:803.

## 13. Ruling 9's closing rules are not implemented: a default-settle hold cannot be closed at its limit without the payer's co-signature, a frozen slice can never be disposed, and the clock then halts

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1165`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. All three parts hold.

**A. Default-settle hold at its limit**
- `HOLD_SETTLE` requires a registered co-signed observation unconditionally (translation.py:1056-1061).
- At `epoch == limit_epoch` the handler's `_guard` refuses release and refund for a default-settle hold (handlers/hold.py:75-80).
- The payer's release needs `default_action == "release"` (translation.py:1165-1171).
- `apply_clock` refuses to advance while `due_holds()` is non-empty (handlers/clock.py; journal.py:441-450).
- So without the payer's co-signature nothing can close the hold, and ledger time stops for every account.

**B. Frozen slice**
- `_plan_dispute_freeze` (translation.py:1282-1337) lets either party freeze up to the whole principal.
- After that, `_guard` refuses release and refund (hold.py:77-78), and `settle_around_slice` leaves the hold open.
- `dispute.disposition` falls through to "not an admitted ledger operation" (translation.py:1014).
- A grep for `HOLD_DISPOSE`, `due_holds`, `time_limit_default` and `claim_window` in `protocol/wwaa_services/ledger_node` returns nothing.
- So Act 3's +80 h disposal (ACT-WALK.md step 10) cannot run, and the clock halts at that hold's limit.

**C. Payer release after the claim window**
- A payer release before `limit_epoch` is refused with `PRINCIPAL_MISMATCH`.
- Ruling 9 says the payer's node may release once the claim window has passed, and ACT-WALK step 8 has Sam's node release at +96 h.
- `claim_window_epochs` is never read. The Act 1 test passes only because Alex, the payee, sends the release.

The PLAN ("If a hold reaches its time limit, the default pinned in its terms executes") and ruling 9 claim behaviour the service does not provide. LIMITATIONS_AND_RECONCILIATION.md does not list it.

**Shortest scenario.**

**A**
1. Sam opens the Act 1 terms and never co-signs.
2. The clock reaches 168; the next advance returns 409 ("hold act1-primary is at its time limit").
3. Alex's `HOLD_SETTLE` is rejected COSIGN_MISSING. Alex's `HOLD_RELEASE` and refund are rejected by `_guard`. Sam's `HOLD_RELEASE` is rejected PRINCIPAL_MISMATCH.
4. The hold and the clock are stuck permanently.

**B**
1. Either party sends `dispute.case_intent` with `held_amount` = principal.
2. `HOLD_FREEZE_SLICE` is final. No later operation can close the hold, and the clock halts at its limit.

**C**
1. At +96 h Sam's node sends `HOLD_RELEASE` for `act1-secondary`.
2. REJECTED PRINCIPAL_MISMATCH.

**Smallest fix proposed.**

In `_plan_hold_instruction`:
- Accept `HOLD_SETTLE` without an observation when `journal.clock() == hold_row.limit_epoch`, `default_action == "settle"` and `frozen_slice == 0`.
- Accept the payer's `HOLD_RELEASE` once `epoch >= opened_epoch + claim_window_epochs` of the pinned line.

In `verify_and_plan_envelope`, admit a two-signature `dispute.disposition` and plan `HOLD_DISPOSE` with the awards supplement.

## 14. Royalty-policy / use-receipt evidence never reaches validators: an Act 2 settle is refused by all three and the chain halts for good

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:792`.

**Verifier's reasoning.**

Followed the path end to end and found no guard. translation.py:939-947 stores royalty_policy / rights.use_receipt only in the caller's ReplicaMetadata and returns zero transactions. service.py:792-803 then keeps that metadata and `continue`s without appending the envelope to block_envelopes (appends happen only at 873/874/942), and 1050-1064 persists it to the sequencer store alone. LedgerOpRequest (contract.py:454-460) has no evidence list, so nothing else carries it. The settle plan ships only the observation (translation.py:1154). On the validator, reexecute_proposal_transactions (translation.py:1969) calls the same _plan_hold_instruction against validator metadata, where royalty_policies is empty (it is only ever written at translation.py:941), so 1104-1108 raises ROYALTY_NO_UTILIZATION_EVENT and validator/service.py:301-302 rejects. _propose_to_one returns None for all three, the block saved at service.py:1122 stays pending, and service.py:717-745 answers 503 to every later ticket. clear_pending_proposal (store.py:221) has no caller anywhere in protocol/ or tests/. The entry conditions are reachable: envelope `type` is an enum over all record types, test_policy_gate_clock_routes.py:205-218 already shows a royalty_policy envelope answered ACCEPTED, and the terms schema allows non-empty rights_dependencies (commerce.py:84-90, 155). The fee-split settle itself is implemented (handlers/hold.py:146-175), so the sequencer side succeeds. No test in tests/protocol submits a settle with rights_dependencies to the service; every ledger_service fixture uses an empty list. Severity stays high: fail-closed, and Act 2 is marked Planned in README, but the halt is deterministic in that flow, ledger-wide, and permanent without editing the sequencer database. A colluding payer and bonded payee can also cause it on purpose.

**Shortest scenario.**

1. Payer's terms envelope with one rights_dependencies entry (royalty_policy_digest P, bom_revision_digest B, fee) finalises as HOLD_OPEN. 2. A royalty_policy envelope with digest P and a rights.use_receipt naming P and B are posted to /ledger/v1/ops; both answer ACCEPTED and live only in sequencer metadata. 3. The co-signed observation is registered, then the payee posts vouch.instruction HOLD_SETTLE. 4. Sequencer plans the settle with the fee supplement and saves pending block N whose envelopes are [observation, settle]. 5. Each validator raises ROYALTY_NO_UTILIZATION_EVENT at translation.py:1104 and rejects. 6. Block N stays pending; every later op, policy update and clock advance returns 503.

**Smallest fix proposed.**

Keep the carrier envelope with each registered policy and receipt in ReplicaMetadata, return both from _plan_hold_instruction in extra_envelopes next to the observation (translation.py:1154), and pre-register them in the pre-pass of reexecute_proposal_transactions the way obs.cosigned / obs.statement are (translation.py:1851-1870).

## 15. Validator re-execution of client.rebind takes the first keyset in the block, so a block with two policy operations is accepted by the sequencer and refused by every validator

Severity: high. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1938`.

**Verifier's reasoning.**

Confirmed by reading both sides. The sequencer plans each policy ticket with its own new_keyset (service.py:901-912) and appends each plan's wrapped envelopes (service.py:942; order is keys, keyset, carrier per translation.py:1766). The validator first collects every unsigned keyset envelope in the block into aux_keysets (translation.py:1848-1850), then for client.rebind uses next(iter(aux_keysets.values()), None) (1935-1939). With another policy operation's keyset earlier in the block, the rebind is planned against that keyset and translation.py:1659-1665 raises KEY_NOT_IN_KEYSET. If the delegate id happened to be present, the keyset commitment would still differ and _apply_and_verify_txs would reject on payload digest. The rebind branch has no account check on the keyset, PolicyUpdateRequest's validator (contract.py:489-496) only validates the body, and no ledger_service test submits a client.rebind. The halt mechanics are the same as finding 1 (pending block never cleared).

One correction to the reviewer: requests arriving during the previous cut are not coalesced. A leader freezes its batch after its own linger window and then waits for the cut lock (service.py:657-676), so both policy requests must arrive within one linger window, 150 ms by default (config.py:34).

Severity raised from medium to high. The effect is a permanent, ledger-wide halt, not a limited one, and a single enrolled owner can cause it deliberately: pre-sign an auth.policy_update (epoch 1 to 2, with new_keyset) and a client.rebind (2 to 3, no new_keyset, new key supplied in new_keys) and post them a few milliseconds apart. In honest use it needs two cold-root operations to coincide within 150 ms, which is rare; if the orchestrator weighs only honest operation, medium is the fallback.

**Shortest scenario.**

1. Within one 150 ms linger window, post auth.policy_update for account A carrying new_keyset KA, then client.rebind (for B, or for A at the next epoch) with no new_keyset. 2. Sequencer plans both (the rebind against a synthesised keyset) and saves pending block N with envelopes [keyset KA, update carrier, (key), rebind carrier]. 3. Each validator sets target_ks = KA for the rebind and raises KEY_NOT_IN_KEYSET at translation.py:1661-1665. 4. No quorum; block N is retried unchanged and every later write returns 503.

**Smallest fix proposed.**

In reexecute_proposal_transactions, bind auxiliary envelopes to their own carrier instead of block-wide: use only the key/keyset envelopes that sit between the previous policy carrier and this one (the sequencer emits them contiguously), and pass None for a rebind when none precedes it. This replaces the next(iter(aux_keysets.values()), None) at translation.py:1935-1939.

## 16. Validator final is committed to two databases non-atomically; an interruption between them leaves the validator permanently unable to apply that height

Severity: medium. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/validator/service.py:502`.

**Verifier's reasoning.**

Order in submit_validator_final is as reported: backup of the staged journal into replica.sqlite3 at :502, self._meta = staged_meta at :518, then record_finalized into the separate validator_votes.sqlite3 at :520 (head and replica_meta, validator/store.py:186-213). Nothing reconciles the two files on start or on a later final. With the replica at N and the vote-store head at N-1, healthz reports N-1 (service.py:157-160), so the sequencer's catch-up (sequencer/service.py:303-333) re-sends proposal N (stored vote returned at validator/service.py:220-246 with no re-execution) and then final N. Final N passes the head and stored-vote checks and re-plans the stored proposal on a clone of the already-advanced replica. I checked the reviewer's idempotence point: journal.apply does replay by tx_id (apply.py:214-215), so a block of only replay-safe transactions, including block 0, heals itself. Planning is what fails: CLOCK_ADVANCE builds its payload from journal.clock() (translation.py:1884-1898), which is already advanced, giving PAYLOAD_DIGEST_MISMATCH; _plan_hold_instruction refuses a hold that is no longer open (translation.py:1031-1036). Both are caught at validator/service.py:503 and returned as applied=False, on every retry. Clock blocks are routine (ruling 9: N hours is N CLOCK_ADVANCE in one block). Two reach notes. The crash variant needs a restart, which the first finding currently makes impossible, so today it is masked and appears once that is fixed. The variant where record_finalized raises (disk full or I/O error on the vote store) needs no restart and is reachable now; there self._meta is already at N, so envelope blocks also fail on nonce replay and history leaves would be appended twice. Medium stands: narrow window or storage fault, fail-closed, one validator lost while 2-of-3 continues.

**Shortest scenario.**

1. Block N holds a CLOCK_ADVANCE (any clock hook); validator V has voted. 2. Final N reaches V; :502 writes block N into replica.sqlite3. 3. record_finalized at :520 raises (vote-store disk full or I/O error), or the process dies before it commits; head stays N-1. 4. Sequencer proposes N+1; V answers 'expected next sequence N'; catch-up re-sends proposal N (stored vote returned) and final N. 5. Final N re-plans CLOCK_ADVANCE from the advanced clock -> PAYLOAD_DIGEST_MISMATCH, applied=False, every time. V never advances or votes again.

**Smallest fix proposed.**

Make the final one atomic commit in submit_validator_final: keep the finalised head and replica metadata in replica.sqlite3 itself (write them into the staged in-memory database before the backup at :502, and have head() and load_metadata() read them from the replica file), so the single backup carries journal, head and metadata together and the vote store keeps only votes. Alternative with two files: write a 'prepared final' row (finalised record plus staged metadata) to the vote store before the backup, and on the next final or on start promote it when substate_digests of the replica already equal the prepared manifest.

## 17. Validator commits journal and head in two files without atomicity; re-execution is not idempotent, so a crash between them strands the replica

Severity: medium. Verdict: PLAUSIBLE. Location: `protocol/wwaa_services/ledger_node/validator/service.py:502`.

**Verifier's reasoning.**

The defect is real in the code. submit_validator_final writes the journal with backup() at line 502, sets self._meta at line 518, and only then calls record_finalized on a different SQLite file (line 520). The constructor and _init_metadata_locked (lines 89-94, 150-155) never compare the journal with the vote-store head. Re-execution over a journal that already contains block N fails for the usual contents: CLOCK_ADVANCE payloads are built from journal.clock() (translation.py:1884-1898), and hold instructions hit 'hold is not open' (translation.py:1032-1036). It would succeed only for terms/HOLD_OPEN and genesis, which replay by tx_id. But the crash-and-restart scenario is not reachable in the current tree: the restarted validator dies in open_threadsafe_journal before serving (the schema finding above). The only reachable form today needs no restart: record_finalized raising after the backup (I/O error, disk full). Then the journal and self._meta are at N while the head is N-1, and redelivery fails with NONCE_REPLAY, 'hold is not open' or the clock digest mismatch. I could not show that fault occurs in practice, so PLAUSIBLE; it becomes a live high-impact defect as soon as reopening is fixed.

**Shortest scenario.**

Today: block N (clock advances or a settle/release) reaches submit_validator_final; line 502 commits replica.sqlite3; record_finalized at line 520 raises (I/O error). Journal and in-memory meta are at N, head stays N-1. Every redelivery of final N returns applied=false, every proposal N+1 is refused with 'expected next sequence N', and _catch_up_validator stops at N. After the restart defect is fixed, a process kill between lines 502 and 520 gives the same stranded replica with no start-up error.

**Smallest fix proposed.**

In ValidatorService.submit_validator_final make the two writes recoverable: record a 'finalising N' intent with the staged metadata in the vote store before the backup, and at start-up or redelivery, when substate_digests(self._journal) already equals the finalised manifest for head+1, complete record_finalized instead of re-executing. Alternatively keep head and metadata in replica.sqlite3 and commit them in the same transaction as the journal.

## 18. await_finality=false operations are acknowledged ACCEPTED but held only in memory, never run on their own, and silently discarded on quorum failure or restart

Severity: medium. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:1353`.

**Verifier's reasoning.**

Confirmed. submit_ledger_op (service.py:1346-1359) appends the ticket to _deferred_queue and returns status ACCEPTED without writing to the store, notifying the condition, or starting a leader. The queue is only drained at line 671, when some later request that goes through _enqueue_and_wait becomes leader. In _process_batch both abort paths set t.error and t.done on every ticket and return (genesis not final, lines 703-717; pending block still without quorum, lines 722-745). The deferred queue was already cleared at line 672, so those tickets are gone with nothing recorded; an exception in the leader or a process exit drops them too. get_ledger_operation (lines 1476-1509) answers 404 unless the operation is stored or inside the pending proposal, so it returns NOT_FOUND for an operation the ledger answered ACCEPTED, even before any failure. The only test using await_finality=False (test_act1_and_replay.py:166-173) submits an obs.statement, which line 1346 excludes from deferral, so the path is untested. No in-repo caller sets the flag (default true), so the effect is limited to callers that use the contract's option: medium.

**Shortest scenario.**

1. Idle ledger, all validators up. POST /ledger/v1/ops with a valid HOLD_RELEASE instruction and await_finality=false -> 200 ACCEPTED. 2. GET /wwap/v1/operations/<id> -> 404, and the release does not execute, until an unrelated write arrives. 3. If that write's batch aborts because a frozen pending block still lacks quorum (lines 722-745), or the process exits first, the operation is dropped; after recovery it never runs and the status route still says 404.

**Smallest fix proposed.**

In submit_ledger_op, do not park the ticket: enqueue it through the normal batch path on a background thread so a leader always runs, and store an ACCEPTED/pending record first so the status route can answer. In _process_batch's abort paths, re-queue deferred tickets instead of discarding them. Or remove the deferred branch and treat the flag as await_finality=true.

## 19. client.rebind accepts an unsigned new_keyset that can replace the cold root and add arbitrary keys

Severity: medium. Verdict: PLAUSIBLE. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:1659`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run. The code defect is real.

- The `client.rebind` record commits only to `new_delegate_key_id` and `writer_fence` (wwaa_core/types/auth.py:564-572).
- The rebind branch (translation.py:1659-1665) validates a caller-supplied `new_keyset` only for shape and for containing the signed delegate id.
- The `auth.policy_update` branch does check `account_id`, `cold_root_key_id` and the signed commitment (1604-1615); the rebind branch has none of these.
- `new_keys` are accepted on digest match (1570-1575).
- The result is installed as the account's keyset and keys (1807-1808), and later updates read the cold root from it (1492).
- Validators reproduce it from the wrapped keyset envelope (1935-1939).
- The signature context's audience and validity window are also unchecked (1504-1537).

I could not establish that an untrusted party can reach it.

- The only caller of `submit_policy_update` is the owner console (owner_console/service.py:614-619), which the PLAN calls "a trusted approval surface" (PLAN.md:150-151).
- The console sends `body` and `signature` only, immediately after the cold device signs. It delivers the signed record to the node only after the ledger call returns.
- Once the rebind is applied, a replay with a different keyset fails the compare-and-swap (translation.py:1543).

So an attacker with only its own enrolled key never holds an unconsumed cold-signed rebind. The remaining routes are a compromised console or tampering on the plain-HTTP hop, which is a documented limit. No rebind test exists. Severity is lowered from high for that reason.

**Shortest scenario.**

1. The holder of a cold-signed `client.rebind` for Sam that is not yet applied (as built, only the owner console) POSTs `/ledger/v1/policy-updates` with that body and signature, plus `new_keyset` {delegate_key_ids [K_signed, K_x], adjudicator_key_ids [A_x], kem_key_id KEM_x, cold_root_key_id C_x} and matching `new_keys`.
2. Lines 1659-1665 pass; validators re-execute with the wrapped keyset. FINAL.
3. `meta.account_keysets["sam"]` now names C_x as cold root, and the real cold root is refused at line 1493.

Not reachable by an ordinary enrolled peer.

**Smallest fix proposed.**

In the `client.rebind` branch of `verify_and_plan_policy_update`, ignore or refuse a caller `new_keyset` and always build the keyset as the existing `else` branch does (current adjudicator, KEM and cold root, plus the signed `new_delegate_key_id`).

At minimum, apply the `account_id` and `cold_root_key_id` checks of lines 1604-1610 and require the adjudicator and KEM ids to be unchanged.

## 20. The ledger service enforces no mandate budget: HOLD_OPEN never carries a budget authority

Severity: medium. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/translation.py:904`.

**Verifier's reasoning.**

Verified by reading the code; no tests were run.

- The `terms` branch builds the HOLD_OPEN supplement as `{"bond_account", "default_action"}` only (translation.py:904-907).
- `_budget_open` returns None when `budget_authority_id` is absent (handlers/hold.py:91-93), so no budget row is created and the BUDGET_EXCEEDED check never runs.
- A grep for `budget` and `mandate` in `protocol/wwaa_services/ledger_node` matches only the status-snapshot import in contract.py.
- The `terms` envelope carries no mandate, and nothing in the service reads one.

PLAN.md:270-271 states "Budget is kept by the ledger per budget authority and never reset". The library supports this; the service does not wire it. It is not among the four shims in the translation.py docstring, nor in LIMITATIONS_AND_RECONCILIATION.md.

The only bound on a terms envelope from an enrolled delegate key is the payer's spendable balance and the payee's free bond cover. Harm needs a delegate key acting outside the node gate (a leaked key before the epoch bump, as in Act 4.3), and the locked value stays in a hold rather than moving to an attacker. Medium is right.

**Shortest scenario.**

1. Sam's cold root issues a 600 KNC mandate.
2. A genesis-enrolled delegate key used outside the gate signs a `terms` envelope with one hold of 1,900 KNC, `bond_ref` = Alex's bond, and a long `max_hold_epochs`.
3. The sequencer verifies only key enrolment (translation.py:842-924) and opens the hold; validators agree. FINAL, no BUDGET_EXCEEDED.
4. About 1,979 KNC of Sam's balance is locked under a key the owner capped at 600 KNC.

**Smallest fix proposed.**

In the `terms` branch of `verify_and_plan_envelope`, require the dispatch to carry the cold-signed mandate, verify it, and pass `budget_authority_id` and `budget_cap` in the HOLD_OPEN supplement. This needs a contract field.

Until that exists, record the gap in the limitations document and correct the PLAN sentence.

## 21. A single validator can abort quorum collection (malformed 200 reply, or a validly signed vote bound to the wrong slot) although two honest validators are up

Severity: medium. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:418`.

**Verifier's reasoning.**

Both paths are real and no guard exists. (a) _propose_to_one catches only httpx.HTTPError, LedgerClientError and OSError (service.py:343-346). A 200 reply reaches resp.json() (contract.py:1258) and ValidatorProposalResponse.model_validate (contract.py:1369, with a model validator at 700-715 that raises ValueError). JSONDecodeError and pydantic ValidationError are ValueError subclasses; LedgerClientError derives from Exception (contract.py:289), so neither is caught. fut.result() at service.py:418 re-raises inside a try whose only handler is concurrent.futures.TimeoutError, and nothing up through _try_finalize_pending_locked, _process_batch or _enqueue_and_wait handles it. The leader's except BaseException (service.py:677-687) fails only tickets still in the queue, so the other tickets of that batch time out with result None. (b) _collect_quorum calls verify_validator_vote without expected_slot_id (service.py:421-429); quorum.py:386 checks the slot only when it is given. verify_quorum passes it (quorum.py:581), so finalize_checkpoint raises CheckpointError (checkpoint.py:428-429), and sequencer/service.py contains no CheckpointError or QuorumError handler. Safety holds in both variants: nothing is finalised.

Severity kept at medium, with a caveat. An honest validator never produces either reply, so the trigger is a misbehaving validator. The code's own claim is narrower than the finding states: quorum.py:6-9 says 2-of-3 tolerates one crashed validator and is not Byzantine-fault-tolerant, and SECURITY.md lists censorship resistance as out of scope, though it also lists one malicious validator as in scope for the planned stack. The effect is loss of finality while that validator keeps answering, and it ends when the operator stops it. If liveness under a misbehaving validator is treated as covered by the documented not-BFT limit, this drops to low.

**Shortest scenario.**

1. Validator 3 answers POST /validator/v1/proposals at once with HTTP 200 and body {}. 2. A client submits an op; the sequencer saves pending block N and calls _collect_quorum. 3. Validator 3's future completes first and fut.result() raises ValidationError; the honest votes are never read and the request fails with 500. 4. Every retry of block N fails the same way. Variant: validator 3 returns a vote signed over the right body digest with a different ctx.operation_id; it is counted with one honest vote, the loop breaks, and finalize_checkpoint raises CheckpointError.

**Smallest fix proposed.**

In _propose_to_one add ValueError to both except clauses so a malformed reply counts as no vote, and in _collect_quorum pass expected_slot_id=checkpoint_slot_id(proposed.body) to verify_validator_vote so the pre-check matches verify_quorum.

## 22. Validator applies a final block to two SQLite files without atomicity; a crash in between can leave it permanently unable to advance while /healthz reports ok

Severity: medium. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/validator/service.py:502`.

**Verifier's reasoning.**

Confirmed. submit_validator_final overwrites replica.sqlite3 with the staged state at line 502 and only at line 520 writes head and metadata to validator_votes.sqlite3 (separate files, validator/service.py:89-90). __init__ and _init_metadata_locked (74-95, 150-155) do no reconciliation between the two. After a crash in that gap, head is N-1, so proposal N+1 is refused with 'expected next sequence' (250-255). The sequencer's _catch_up_validator (service.py:303-333) re-sends proposal N, which returns the stored vote without re-execution (validator/service.py:220-244), then final N, which re-executes on a clone of the replica that already contains N (line 476).

I checked each transaction kind. CLOCK_ADVANCE rebuilds its payload from the already advanced journal.clock() and raises PAYLOAD_DIGEST_MISMATCH (translation.py:1884-1898). HOLD_SETTLE and HOLD_RELEASE fail at 'hold is not open' (translation.py:1031-1036). Policy updates fail because the journal's stored update digest has moved, which changes the rebuilt journal policy body (translation.py:1549-1552, 1644). Only blocks whose transactions re-plan identically heal, through the tx_id replay in apply.py:211-212. The final then returns applied=False every time, catch-up returns, and the validator never votes again; get_healthz hard-codes status ok (validator/service.py:162-163). The sequencer's own two-file commit (service.py:476-485 then 616) does heal, because it re-applies the stored planned transactions rather than re-planning.

No test covers this: stop_validator only flips a transport flag (core.py:292-294). Medium is right. The window is a few milliseconds (a metadata JSON dump plus one commit), nothing is finalised wrongly and no funds move, but redundancy is silently lost and the next validator outage stops finality.

**Shortest scenario.**

1. Block N containing one CLOCK_ADVANCE reaches quorum and the final is delivered to validator 2. 2. Validator 2 runs the backup at line 502, then the process is killed before record_finalized at line 520 commits. 3. After restart its head is N-1 while the replica clock is already advanced. 4. Proposal N+1 is refused; catch-up replays proposal N (stored vote) and final N; re-execution raises PAYLOAD_DIGEST_MISMATCH and the final returns applied=False. 5. This repeats for every later block; /healthz still reports ok and the ledger runs on two validators.

**Smallest fix proposed.**

In submit_validator_final, write a pre-commit row (finalised checkpoint plus staged metadata) to the vote store before the backup and promote it afterwards. In ValidatorService.__init__, if such a row exists, compare substate_digests of the replica with that checkpoint's compartment roots: promote it when they match, delete it when they do not.

## 23. Nothing ties a validator key to one genesis or to its own vote history; chain identity excludes genesis content

Severity: low. Verdict: PLAUSIBLE. Location: `protocol/wwaa_services/ledger_node/validator/service.py:151`.

**Verifier's reasoning.**

The code facts are accurate. _derive_execution_domain_digest hashes only asset_id, branch_id, exponent, log_namespace, protocol_id and validator_set_digest (bootstrap/genesis.py:219-238); _derive_genesis_checkpoint_digest adds issuer and initial_epoch but no accounts, balances or initial operations (:241-260). The vote slot is checkpoint:<namespace>:<branch>:<sequence> (quorum.py:161-164). _init_metadata_locked loads saved metadata with no comparison to the loaded genesis (validator/service.py:150-155), and votes are keyed by sequence only (validator/store.py:19-24). The test rig does reuse one key directory and one genesis across fresh data directories (conftest.py:137-152 with core.py:107-109), so differing validly signed block-1s under one chain identity already exist within a test session. What I could not establish is reachability inside the claimed envelope. The outcome needs the validator's vote store removed while its key volume is kept, and the sequencer's data removed too: if only the validator's data goes, catch-up replays the archived proposals and the validator re-signs the same bodies, which is not equivocation. No code path, Make target or documented procedure performs that partial wipe; `down -v` removes the keys as well. The 'edited seed' variant additionally needs the genesis volume removed, because bootstrap refuses to replace a differing genesis.json (bootstrap/__main__.py:186-193). validator/store.py:6-7 limits its promise to 'without tampering with the validator's disk', and docs/design/CONTRACTS.md:72 states that the preimage of execution_domain_digest is not frozen. So this is a real missing binding, not a broken stated property. It matters more while the first finding stands, since deleting data volumes is then the only way back from a restart.

**Shortest scenario.**

1. Chain runs to height k. 2. An operator removes ledger-sequencer-data and the three validator-N-data volumes but keeps validator-N-keys and genesis. 3. Services start: empty vote stores, same keys, same execution_domain_digest and slot ids; block 0 is rebuilt identically, block 1 differs from the old block 1. 4. Two different 2-of-3-signed checkpoints now exist for slot checkpoint:<ns>:<branch>:1; verify_checkpoint with the current genesis accepts both. Requires that manual partial wipe.

**Smallest fix proposed.**

In ValidatorService._init_metadata_locked, store genesis_digest(genesis) in the vote store on first use and refuse to serve when a stored value differs; add the genesis content digest to the preimage in _derive_execution_domain_digest so a different genesis gives a different signed domain. To cover a wiped data volume with unchanged genesis, keep validator_votes.sqlite3 on the keys volume (construct ValidatorVoteStore under config.keys_dir) so the key and its vote history share one lifetime.

## 24. Keystore silently mints a new validator identity when the key file is absent, and silently repairs loose permissions instead of refusing

Severity: low. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/validator/keystore.py:81`.

**Verifier's reasoning.**

Behaviour is as described. _load_or_generate_keypair generates and writes a new keypair whenever the path does not exist (keystore.py:80-88); there is no first-start marker and no look at genesis or at an already exported public record. The constructor then rewrites pub_dir/validator_public_key.json on every start (:161-165). For an existing file it calls os.chmod(path, 0o600) before reading (:67-68) and never inspects the prior mode. The loaded public key is only length-checked, not checked against the secret key (:74-78). _atomic_write_secret fsyncs the temp file and renames without fsyncing the directory (:53-57). The only downstream guard is the KEY_NOT_IN_KEYSET refusal per proposal (validator/service.py:211-217); get_healthz reports status ok with the new key id and never consults genesis (:157-168). The existing test only asserts that key files end up 0600 (test_policy_gate_clock_routes.py:450-451). Limits on the finding: every outcome is fail-closed (no vote from the new key can count, and the sequencer's verify_validator_vote would reject it as well), no secret is exposed, and no document promises a refusal; the only wording at odds with the code is the module docstring's 'On first start'. The missing-file precondition needs the keys volume recreated by hand; the power-cut window is very narrow. Low is right, and this sits close to hardening.

**Shortest scenario.**

Permissions: set validator_128s.key.json to 0644, start the validator; it tightens the mode and signs with the key, with no refusal and no log line. Identity: with genesis pinning key K, remove validator-2's key file and restart; a new key K' is generated, validator_public_key.json is overwritten, /healthz returns ok with K', and every proposal is answered KEY_NOT_IN_KEYSET.

**Smallest fix proposed.**

In _load_or_generate_keypair, replace os.chmod with a stat check that raises when the mode has any group or other bits, and generate only when ValidatorKeystore.__init__ finds neither the key file nor an existing pub_dir/validator_public_key.json; raise otherwise. Optionally have ValidatorService._ensure_genesis_locked fail (and healthz report it) when self.key_id is not in the genesis validator set.

## 25. Wildcard-bind refusal is a five-string denylist; equivalent spellings pass

Severity: low. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/config.py:38`.

**Verifier's reasoning.**

reject_wildcard_bind (config.py:41-46) only tests membership in the five-string set at :38; nothing in ledger_node parses the address (no use of ipaddress or is_unspecified). parse_address_port turns 'tcp:0:7200' into ('0', 7200) via rsplit and passes '0' to that check (:69-76), and both config dataclasses call only the same check in __post_init__ (:124-126, :155). __main__.py:81 hands the string to uvicorn.Config unchanged. I confirmed offline, with numeric-only address parsing, that '0', '0.0.0' and '00.0.0.0' are outside the set and parse to 0.0.0.0, and that '::0' and '0:0:0:0:0:0:0:0' parse to '::' (run on this macOS host; glibc treats '0' the same way). The existing test covers only '0.0.0.0' and '::' (test_policy_gate_clock_routes.py:479-489). The docstring at config.py:8-9 says wildcard binds are refused, so the claim is wider than the check. It needs a mis-set environment value or CLI flag; the committed compose uses explicit addresses, and the validator routes are unauthenticated only on the internal ledger network. Low stands.

**Shortest scenario.**

Set WWAA_LISTEN=tcp:0:7200 (or --bind-address 0, or --bind-address ::0) for the sequencer. parse_address_port returns ('0', 7200), reject_wildcard_bind('0') passes, SequencerConfig accepts it, and uvicorn binds 0.0.0.0, so the sequencer API listens on the mesh, ledger and hooks networks at once.

**Smallest fix proposed.**

In reject_wildcard_bind, parse the value with ipaddress.ip_address (after stripping brackets) and raise when parsing fails or when is_unspecified is true, also checking ipv4_mapped for '::ffff:0.0.0.0'. That refuses '0', '0.0.0', '::0', the long IPv6 form and hostnames, so only explicit literal addresses reach uvicorn.

## 26. Quorum collection stops at the threshold, so no finalised block ever carries three signatures (the documented 3-of-3 display cannot occur)

Severity: low. Verdict: CONFIRMED. Location: `protocol/wwaa_services/ledger_node/sequencer/service.py:433`.

**Verifier's reasoning.**

Confirmed. _collect_quorum appends one vote per completed future and breaks as soon as len(valid_votes) >= threshold (service.py:430-434). finalize_checkpoint stores exactly the votes it was given (checkpoint.py:436), and the same path cuts block 0 (service.py:299). No code attaches a later vote to a stored checkpoint: a search for any such function, or for a signature count other than len(finalized.signatures) at service.py:610, finds nothing. PLAN.md:216 says blocks are 'shown as 2-of-3 or 3-of-3', and appendix-N-signature-block-and-time-budget.md:46 says the third signature attaches on arrival and is shown as late. The only service test on the count asserts 2 with one validator stopped (test_quorum_and_validators.py:53); none asserts 3 with all healthy. Safety is unaffected, so low is correct: a documented display state that the code cannot produce.

**Shortest scenario.**

1. All three validators are healthy and vote for block N. 2. The first two votes to arrive are accepted and the loop breaks; the third reply is discarded when the pool is shut down. 3. The stored finalized.checkpoint and the stream event's signature_count carry 2, for every block including genesis.

**Smallest fix proposed.**

Either correct PLAN.md:216 to say a finalised block carries exactly the threshold number of signatures, or in _collect_quorum, after reaching the threshold, also verify and append any futures that are already done before calling finalize_checkpoint.


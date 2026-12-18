# Ledger service: re-review of fix round 1

Read-only re-review of the ledger service's fix round for [independent review 1](LEDGER-REVIEW-1.md) (26 findings), against ruling 12 in [RULINGS.md](../RULINGS.md). Four reviewers each took a group of the original findings and tried to show the fix does not close it, or opened a new defect; for each group a second agent tried to refute every claim by reading the code. All 26 claims were confirmed; none was refuted. Several groups reported the same defect, so they are merged below into 15 distinct findings (8 high, 5 medium, 2 low). The rulings that decide how to fix them are ruling 18.

Status: PARTLY = the original scenario is closed but a close variant is not; REGRESSION = the fix introduced the defect.

| # | Severity | Status | Where | Finding | Relates to |
|---|---|---|---|---|---|
| R1 | high | PARTLY | `protocol/wwaa_ledger/handlers/clock.py:28` | A hold with a frozen slice still stops the ledger clock at its limit; one party can keep time stopped by withholding its disposition signature | 9, 13 |
| R2 | high | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/translation.py:581` | The ledger's own time-limit transaction id can be taken in advance by a caller's operation id, which stops the clock | new (fix for 9, 13) |
| R3 | high | PARTLY/REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:93` | Sequencer and validators iterate registered mandates and use receipts in different orders, so first-match selection diverges and every validator refuses the block | new; 7, 12, 14 |
| R4 | high | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1419` | Registered mandates and budget rows are keyed by the caller-chosen mandate id with no account scope: another account can replace a payer's mandate or switch its cap off | 20 |
| R5 | high | PARTLY | `protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:81` | With no registered mandate the hold opens uncapped, and nothing in the services registers mandates | 20 |
| R6 | high | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/service.py:595` | A validator that signed a block the sequencer then abandons can never vote or apply a final at that height again, and still reports ok | new (abandon rule of 7, 12, 14); 21, 22 |
| R7 | high | PARTLY | `protocol/wwaa_services/ledger_node/sequencer/translation.py:626` | A rights fee larger than the hold makes the automatic settle fail, and the failure stops the clock | 9, 13 |
| R8 | high | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/translation.py:1189` | A disposition applied before the hold is settled around the slice returns the undisputed principal to the payer | new (13) |
| R9 | medium | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/translation.py:2678` | Validators run a registration co-batched with a clock advance after the clock and its defaults, the sequencer before: the block is refused | new; 7, 12, 14 |
| R10 | medium | REGRESSION | `protocol/wwaa_services/ledger_node/sequencer/translation.py:623` | The time-limit default settles a rights-dependent line with no fee split when no unused receipt exists, a settlement the direct path refuses | new (9, 13) |
| R11 | medium | PARTLY | `protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:55` | The settle slot is inferred from slot order by a stand-in, not named on the hold line, so an observation the terms did not name can settle a line | 3 |
| R12 | medium | PARTLY | `protocol/wwaa_services/ledger_node/validator/service.py:714` | A storage failure while a validator stages or copies a final block is not caught: it answers 500, cannot advance, and health stays ok | 16, 17, 22 |
| R13 | medium | PARTLY | `protocol/wwaa_ledger/journal.py:303` | The journal's schema install is not atomic and the reopen guard keys on the first table, so an interrupted first open leaves a data file that never works | 4, 5 |
| R14 | low | PARTLY | `protocol/wwaa_services/ledger_node/sequencer/translation.py:266` | The state digest's docstring says it covers all decision-relevant metadata; two fields later decisions read are left out | 7 |
| R15 | low | PARTLY | `tests/protocol/ledger_service/test_review1_auth_repro.py:523` | Unauthorised-operation tests mostly assert a status and reason code, not that no state changed | 1, 2 |

## R1 (high): A hold with a frozen slice still stops the ledger clock at its limit; one party can keep time stopped by withholding its disposition signature

`protocol/wwaa_ledger/handlers/clock.py:28`; relates to original findings 9, 13.

**Reasoning.** Followed the path; no guard found. Established by reading, not run.

- protocol/wwaa_services/ledger_node/sequencer/translation.py:785-789 runs the derived default only when frozen_slice == 0, or when the default is settle and frozen_slice < principal. A release-default hold with any slice, or a fully frozen hold, gets nothing.
- protocol/wwaa_ledger/handlers/clock.py:28-33 is unchanged by the fix commit and still raises ClockRejected while journal.due_holds() is non-empty (journal.py:466-475: open and limit_epoch <= epoch).
- For a settle-default hold with a partial slice, the derived settle goes through settle_around_slice, which leaves the hold open with principal == frozen_slice. The next tick is refused the same way.
- sequencer/service.py:1247-1256 turns the error into 409 for the whole request.
- No account can clear it alone: handlers/hold.py:77-78 refuses release and refund on a frozen hold, translation.py:1925 refuses the payer's release, and a release-default line has no settle slot. Only the two-signature disposition works, and only while epoch <= limit (hold.py:72).
- _plan_dispute_freeze (translation.py:2058-2123) lets either party freeze any amount from 1 unit up.

It is worse than reported: the payer needs no counterparty. Terms name any posted bond without the payee's consent (_resolve_bond_for_terms), so one account can open a 1-unit hold, freeze it, and never sign a disposition. Ledger time then stops for good.

test_finding_9_13_time_limit_defaults_claim_window_and_dispose never advances a frozen hold to its limit. Severity kept at high to match the original rating of the same outcome (ledger time stops; blocks still finalise).

**Scenario.** 1. Sam sends terms with one line: hold h1, amount 1, max_hold_epochs 1, default release, bond_ref = Alex's bond. HOLD_OPEN is final.
2. Sam sends dispute.case_intent for h1 with held_amount 1. HOLD_FREEZE_SLICE is final.
3. Clock advance by 1 succeeds (epoch 1 = the limit); the frozen hold is skipped at translation.py:786-789.
4. Every later advance answers 409 'hold h1 is at its time limit; the pinned default is release'.
5. Alex's release and refund are refused ('a frozen slice is closed by settlement or disposal'). Only a disposition co-signed by Sam would clear it.

**Smallest fix suggested.** In apply_clock (protocol/wwaa_ledger/handlers/clock.py:28), do not refuse the tick for a due hold whose frozen_slice != 0; the undisputed part is already closed by the derived default in plan_and_apply_clock_advance. Then let HOLD_DISPOSE run after the limit: _guard in handlers/hold.py:72 and _check_open as called by dispose_slice in wwaa_core/vouch/holds.py. For a release-default hold with a partial slice, the derived default also has to return the undisputed part around the slice. What a slice is worth past its limit needs a ruling.

*Also reported as:* A hold with a frozen slice still blocks the clock at its time limit; one party can keep it blocked (`protocol/wwaa_services/ledger_node/sequencer/translation.py:786`).

*Its scenario.* 1. Sam opens a hold (default_action release, max_hold_epochs m) at epoch e0. 2. Sam (or the payee) sends one dispute.case_intent naming itself claimant; HOLD_FREEZE_SLICE is final. 3. Operator advances: at e0+m the hold is skipped by _close_due_at_current_epoch, the next CLOCK_ADVANCE hits apply_clock's due-hold check, ClockRejected, request answered 409. 4. The clock stays at e0+m until both parties sign a dispute.disposition; one party withholding its signature keeps ledger time stopped for everyone.

*Also reported as:* A hold with a frozen slice still blocks the clock at its limit; one party can stop ledger time by freezing a slice and withholding its disposition signature (`protocol/wwaa_services/ledger_node/sequencer/translation.py:786`).

*Its scenario.* 1. Sam (payer) or Alex (payee) of any open hold submits dispute.case_intent with claimant_authority_id = self and any held_amount up to the principal. HOLD_FREEZE_SLICE is FINAL.
2. The clock reaches that hold's limit_epoch. For a release default the hold is skipped. For a settle default the undisputed part is paid, and on the next pass the hold (principal == frozen_slice) is skipped.
3. CLOCK_ADVANCE raises ClockRejected('hold ... is at its time limit') and the clock request gets 409. Every later advance fails the same way, and slashes due in those requests are discarded with the snapshot.
4. The party that froze the slice never co-signs dispute.disposition. Ledger time stays at that epoch for every account.

## R2 (high): The ledger's own time-limit transaction id can be taken in advance by a caller's operation id, which stops the clock

`protocol/wwaa_services/ledger_node/sequencer/translation.py:581`; relates to original findings new (fix for 9, 13).

**Reasoning.** Followed the path and found no guard. LedgerOpRequest.operation_id is any IdentStr (contract.py:457, ID_PATTERN in wwaa_core/types/model.py:34); submit_ledger_op (sequencer/service.py:1507-1595) and _process_batch (service.py:993-996) pass it straight to verify_and_plan_envelope, which sets the HOLD_OPEN tx_id to derive_line_id(operation_id, hid) (translation.py:1525). The sequencer never compares it with the signed context's operation_id (only validators read ctx operation_id, translation.py:2859, and then overwrite tx_id with the proposal's at :2882-2885). No reserved prefix exists anywhere (grep for time-limit / bond-slash / reserved in ledger_node and wwaa_ledger finds only the derivation sites). The default is planned with derive_line_id(f"time-limit-{epoch}", hold_id) (translation.py:581) and always runs at epoch == limit_epoch because the clock moves one tick at a time with a due check after each tick (translation.py:799-830). journal.apply looks up the tx_id first (wwaa_ledger/apply.py:214) and _replay raises IdempotencyConflict for a different body (apply.py:161); IdempotencyConflict is a JournalError (journal.py:49), which service.py:1247-1256 turns into 409 'Clock Advance Refused' and drops the staged snapshot. The collision is on the sequencer, so validators never see the block. No test uses an operation id of this shape (grep of tests/protocol for time-limit / bond-slash is empty). Severity kept at high: time stops for every account after one request, but blocks without a clock tick still finalise and the original clock-blocking findings 9/13 were rated high.

**Scenario.** 1. Epoch e0. Sam posts a terms envelope with hold_id "h1", max_hold_epochs m, operation_id "time-limit-<e0+m>"; it finalises with HOLD_OPEN tx_id "time-limit-<e0+m>:h1". 2. Operator advances the clock to e0+m: after the tick, _close_due_at_current_epoch plans the default with the same tx_id; journal.apply raises IdempotencyConflict; the whole clock request gets 409 and nothing is staged. 3. Every later advance that reaches e0+m fails identically; the clock is capped at e0+m-1 until h1 is closed another way (payee release or co-signed settle), so no other hold default or bond slash runs. The bond-slash id (translation.py:715-718, "bond-slash-<epoch>-<n>:<owner>") can be pre-empted the same way by a hold whose hold_id is the obligor's account id.

**Smallest fix suggested.** Reserve the ledger's own id namespaces: refuse an operation_id starting with time-limit-, bond-slash-, clock-, genesis- or policy in SequencerService.submit_ledger_op / verify_and_plan_envelope, and refuse any non-ledger-principal tx_id with those prefixes in reexecute_proposal_transactions (or prefix every account-originated tx_id in derive_line_id call sites with a fixed account namespace).

*Also reported as:* The automatic default uses a transaction id that a payer can occupy in advance (`protocol/wwaa_services/ledger_node/sequencer/translation.py:581`).

*Its scenario.* 1. Clock at 0. Sam submits LedgerOpRequest(operation_id='time-limit-2') carrying terms with one line: hold_id 'h1', amount 1, max_hold_epochs 2, default_action 'settle'. HOLD_OPEN is final with tx_id 'time-limit-2:h1'.
2. Advance the clock by 1 (epoch 1), then by 1 again.
3. After the tick to 2, the derived HOLD_SETTLE has tx_id 'time-limit-2:h1'. journal.apply raises IdempotencyConflict; the answer is 409 'Clock Advance Refused' and the clock stays at 1.
4. Every later advance repeats step 3 until Alex releases h1.

## R3 (high): Sequencer and validators iterate registered mandates and use receipts in different orders, so first-match selection diverges and every validator refuses the block

`protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:93`; relates to original findings new; 7, 12, 14.

**Reasoning.** Sequencer: after each block it saves the pending bundle with json.dumps(sort_keys=True) (sequencer/store.py:214), reads it back (service.py:1346-1347), builds new_meta = ReplicaMetadata.from_dict(bundle['meta']) (622) and sets self._meta = new_meta (780). from_dict keeps the loaded order (translation.py:382 registered_mandates, 379 use_receipts), so the sequencer's dicts are in key order. Validators: staged_meta = meta.clone() (validator/service.py:431, 683), clone uses deepcopy (translation.py:256-258), which keeps insertion order, and self._meta = staged_meta (753). Only a restart reloads them sorted (296-300). Selection is first-match. resolve_mandate_for_terms loops over candidates and returns the first mandate that passes (_pending_contract.py:93-120). The direct rights settle (translation.py:1844-1852), the time-limit default (614-622) and the validator's default re-run (2741-2748) all use next() over use_receipts.values(). The chosen mandate's budget_authority_id goes into the hold and budget rows, which feed the holds and budgets substates (wwaa_ledger/state.py:61, 111-125). The chosen receipt decides used_utilization_events, which state_digest covers (translation.py:296). state_digest hashes the dicts canonically, so the order itself is invisible, but a different choice gives different substates, and the validator rejects at validator/service.py:477. Two rejections abandon the block (service.py:567-603), and a retry rebuilds the same divergent choice. No test registers two mandates for one payer or two receipts for one policy and BOM.

**Scenario.** 1. Sam's cold root registers mandate-b9... (block N), then mandate-a1... (block N+1). Both are live, allow PAY_HOLD to Alex, and have their own budget ids.
2. Sam's node dispatches terms; ctx.authority_id is 'delegate-<runtime>', which names no mandate.
3. The sequencer (sorted) binds mandate-a1's budget; each validator (insertion order) binds mandate-b9's. The holds and budgets substates differ, the block is rejected and abandoned, and co-batched operations are REJECTED. Every retry repeats this until two validators restart.
The same happens with two rights.use_receipt for one policy and BOM registered in descending-digest order: each settle of the rights hold, and each clock advance that reaches its limit, is rejected.

**Smallest fix suggested.** Choose canonically in both places. In resolve_mandate_for_terms iterate sorted(candidates, key=lambda m: str(m['mandate_id'])). In the three use-receipt next() scans (direct settle, _plan_due_hold_default, and the validator's default re-run) iterate sorted(meta.use_receipts.items()). A broader alternative is to make ReplicaMetadata.clone return dicts in key order on both sides.

*Also reported as:* Sequencer and validators pick a use receipt in different orders, so a rights-dependent automatic settle is rejected by every validator (`protocol/wwaa_services/ledger_node/sequencer/translation.py:617`).

*Its scenario.* 1. Hold H: default settle, terms with rights dependency (P, B). Policy P and receipt R1 for (P, B) are registered and final.
2. Any enrolled account registers R2 for the same (P, B) with a different utilization_event_digest, where R2's record digest sorts before R1's. Final in a later block.
3. Sequencer order is now R2, R1; validators hold R1, R2.
4. Alex sends HOLD_SETTLE for H with a valid co-signed observation. The sequencer marks R2's event, each validator marks R1's, and all three reject with 'sub-state digests do not match'. The operation is recorded REJECTED.
5. At H's limit the derived default diverges the same way; each clock request gets 409 'Block Rejected' until two validators are restarted.

*Also reported as:* Sequencer and validators iterate registration maps in different orders, so a second mandate or second use receipt makes every validator refuse (`protocol/wwaa_services/ledger_node/sequencer/translation.py:1848`).

*Its scenario.* Receipts: 1. Use receipt U1 is registered and consumed by a first rights-fee settlement. 2. U2 (same royalty policy and BOM revision, new utilization event) is registered. 3. Payee sends HOLD_SETTLE for the second hold. Validators (insertion order) pick U1, find it used and refuse with ROYALTY_NO_UTILIZATION_EVENT; the sequencer picks U2 only if digest(U2) < digest(U1), otherwise it refuses the operation itself. Either way the settlement never finalises; if the sequencer proposed it, the block is abandoned with all co-batched operations REJECTED. Mandates: Sam's cold root registers mandate-b1 then mandate-a1 (both allow PAY_HOLD to alex, different budget_authority_id); Sam's delegate posts terms; sequencer binds a1's budget, validators bind b1's; all three reject; repeats until every validator restarts.

## R4 (high): Registered mandates and budget rows are keyed by the caller-chosen mandate id with no account scope: another account can replace a payer's mandate or switch its cap off

`protocol/wwaa_services/ledger_node/sequencer/translation.py:1419`; relates to original findings 20.

**Reasoning.** _verify_mandate_registration (translation.py:1073-1165) checks everything against the mandate's own principal_id: cold-root key, purpose, audience, policy epoch, expiry, payload digest, signature, nonce. It never looks at an existing entry. The record validator puts no structure on mandate_id or budget_authority_id beyond the ident pattern (wwaa_core/types/auth.py:143-170, 213-228). Line 1419 then assigns registered_mandates[mandate_id] unconditionally. resolve_mandate_for_terms filters by principal_id == signer and returns (None, None, None, None) when none is left (_pending_contract.py:78-82), and translation.py:1521-1523 adds the budget fields only when a mandate was resolved, so HOLD_OPEN is applied with no cap (handlers/hold.py:92-93 returns None). The same code runs on validators, so they agree and the block is final. Budget rows are keyed by authority_id alone (journal.py:389-392; handlers/hold.py:96-101), so the cross-account variant also holds: a different cap seeded first makes the victim's HOLD_OPEN fail with 'budget cap does not match the stored authority'; the same cap lets another account's holds consume the victim's cap. test_finding_20_mandate_registration_enforces_ledger_budget registers one mandate for sam and has no second registrant. Overspend additionally needs Sam's delegate to exceed the cap, which is exactly the fault the ledger-side cap exists for, so high is kept (the original 20 was medium because it was a missing control; this lets a counterparty remove it).

**Scenario.** 1. Sam's cold root registers mandate_id "mandate-sam-f20" with a per-asset limit of 600; final. 2. Alex's cold root signs a valid mandate with principal_id alex and the same mandate_id and registers it; the map entry is now Alex's on every replica. 3. Sam's delegate posts terms locking 700: no mandate with principal sam is found, the HOLD_OPEN supplement carries no budget_authority_id, the block is final. Spend over Sam's registered cap is accepted after one registration by another enrolled account. Variant: Alex registers a mandate naming Sam's budget_authority_id and opens a hold first; Sam's holds then fail (different cap) or are counted together with Alex's (same cap).

**Smallest fix suggested.** In verify_and_plan_envelope's auth.mandate branch, refuse when registered_mandates already holds that mandate_id for a different principal_id (or key the map by principal_id plus mandate_id), and bind the budget row to the payer by passing f"{signer_id}:{budget_authority_id}" as budget_authority_id in the HOLD_OPEN supplement.

*Also reported as:* Registered mandates and budget rows are keyed by issuer-chosen ids with no account scope: another account can replace a payer's mandate or share and poison its budget (`protocol/wwaa_services/ledger_node/sequencer/translation.py:1419`).

*Its scenario.* 1. Sam's cold root registers mandate M (principal sam, budget_authority_id B, cap 600).
2a. Alex's cold root registers an auth.mandate with mandate_id M and principal_id alex; every check passes, and registered_mandates[M] is now Alex's. Sam's next terms dispatch resolves no mandate and opens uncapped.
2b. Alternatively Alex registers its own mandate with budget_authority_id B and cap 600, and opens 600 KNC of holds as payer. Sam's next hold is refused with BUDGET_EXCEEDED. If Alex's hold created row B first with another cap, every Sam hold under B fails with 'budget cap does not match the stored authority'.

## R5 (high): With no registered mandate the hold opens uncapped, and nothing in the services registers mandates

`protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:81`; relates to original findings 20.

**Reasoning.** resolve_mandate_for_terms (_pending_contract.py:78-82) returns (None, None, None, None) when no registered mandate has principal_id == signer. The docstring (71-73) calls this deliberate backward compatibility. The terms branch (translation.py:1474-1486) raises only when m_err is set, and adds budget_authority_id and budget_cap to the HOLD_OPEN supplement only when both are present (1521-1523). The journal's _budget_open (handlers/hold.py:92-93) returns None without budget_authority_id, so no cap is applied. Validators call the same verify_and_plan_envelope, derive the same result and sign. ctx.authority_id is only a preference: 85-88 fall back to all of the payer's mandates. Nothing compares the mandate's delegate_id with the signing key. In the services, the node only stores a cold-signed mandate locally (agent_node/runtime/approvals.py:405-436). The only other auth.mandate code paths are signer and cold-device signing and owner-console card building; no service submits an auth.mandate envelope to the ledger. Ruling 12 requires the dispatch to name its mandate and the ledger to refuse spend over the cap, so failing open does not meet it. test_finding_20_mandate_registration_enforces_ledger_budget registers a mandate first and never opens a hold for a payer without one. Since this round the ledger itself settles a settle-default hold at its limit (_plan_due_hold_default), so an over-cap hold is now paid out with no further signature.

**Scenario.** 1. Sam's mandate (600 KNC cap) exists only in Sam's node; it is never registered with the ledger.
2. Sam's delegate key, used outside the node gate, signs terms with one hold line of 1,900 KNC, default_action settle, a short max_hold_epochs, and a bonded payee.
3. resolve_mandate_for_terms returns no budget and no error. HOLD_OPEN has no budget fields; validators agree; FINAL.
4. At limit_epoch, _close_due_at_current_epoch settles 1,900 KNC to the payee.

**Smallest fix suggested.** In resolve_mandate_for_terms, when account_mandates is empty return ACTION_NOT_IN_MANDATE instead of (None, None, None, None). Require ctx.authority_id to equal a registered mandate_id of the signer, with no fallback to other mandates. Check the mandate's delegate_id against the signing delegate. Have the node submit the cold-signed auth.mandate to the ledger in _apply_verified_mandate.

## R6 (high): A validator that signed a block the sequencer then abandons can never vote or apply a final at that height again, and still reports ok

`protocol/wwaa_services/ledger_node/sequencer/service.py:595`; relates to original findings new (abandon rule of 7, 12, 14); 21, 22.

**Reasoning.** Followed both sides. On REJECTED the sequencer records the operations as rejected and clears only its own pending row (sequencer/service.py:564-596); the next batch is cut at the same height (next_seq = prev_seq + 1, :931-932). The validator store has no delete or supersede for votes (validator/store.py: only record_vote_intent INSERT and store_signed_vote UPDATE). A validator that voted D1 at height N refuses D2 before anything else (validator/service.py:379-394, COORDINATE_ALREADY_SIGNED) and refuses the quorum-signed final because its stored vote has another digest (:646-655, applied=False). _deliver_final_to_all retries proposal plus final once and swallows the result (sequencer/service.py:403-413); _catch_up_validator stops at the first applied=False (:355-356). For later heights the validator answers 'expected next sequence N' (:409-414), catch-up fails again, and _propose_to_one returns kind="rejected" for everything that is not VERIFICATION_UNAVAILABLE (:386-389), so the stuck validator is a standing rejection; with reject_limit = 2 (:430) one more refusal from a second validator abandons a block, and if the third validator had accepted that block it becomes stuck the same way, after which every block is abandoned and every operation is answered REJECTED while sequencer /healthz reports ok (:1698, no pending). The stuck validator's own /healthz also says ok (validator/service.py:312-316), against ruling 12's 'never reports healthy while unable to advance'. The round's own test produces the state: test_finding_7_12_14_deterministic_rejection_abandons_pending_block replaces only validator-1 and validator-2 transports (lines 463-469), validator-3 receives and signs the real proposal, and the last assertion is only clk.checkpoint_seq == "1" (line 503). The split vote needs replicas to disagree, which is a fault (the map-order finding after one restart, or one misbehaving validator plus one transient refusal), so high stands. Derived from the code; not run.

**Scenario.** 1. Block N (digest D1) is proposed; validator-3 signs it, validators 1 and 2 answer accepted=false. 2. Sequencer clears pending and answers the operations REJECTED. 3. Next write is cut as block N with digest D2: validator-3 answers COORDINATE_ALREADY_SIGNED, validators 1 and 2 sign, N is final. 4. Final delivery to validator-3 returns applied=false (stored vote is D1); the retry gets the same answers. 5. Every later proposal gets 'expected next sequence N' from validator-3 and counts as a rejection. Validator-3 is out for good without editing validator_votes.sqlite3; the chain is 2-of-2 and one further split vote takes a second validator out and halts finality.

**Smallest fix suggested.** In ValidatorService.submit_validator_final, when the stored vote is missing or has another digest, do not return applied=False: verify the quorum (already done at :596), re-execute the proposal delivered with the final (carry it in the final/catch-up request or store it unsigned when refusing at :389) and apply it without signing anything. In SequencerService._propose_to_one classify COORDINATE_ALREADY_SIGNED and sequence/head-mismatch answers as "unavailable" (no vote), not "rejected".

*Also reported as:* A validator that signed a block the sequencer then abandons can never apply the block finalised in its place, and still reports ok (`protocol/wwaa_services/ledger_node/validator/service.py:647`).

*Its scenario.* 1. Block X is proposed at sequence 1. Validators 1 and 2 answer accepted=false with a reason other than VERIFICATION_UNAVAILABLE. Validator-3 re-executes X, records the vote intent and signs (validator/service.py:507, 535).
2. The sequencer returns REJECTED on the second rejection (sequencer/service.py:482), records the operations as REJECTED and clears the pending proposal (:595).
3. The next request builds block Y at sequence 1. Validator-3 answers COORDINATE_ALREADY_SIGNED; validators 1 and 2 sign; Y is final.
4. Final Y reaches validator-3: stored vote digest X != Y, so applied=false with VERIFICATION_UNAVAILABLE (validator/service.py:646-655). The re-sent proposal Y and final Y are refused the same way.
5. Validator-3 GET /healthz returns status ok at head 0, before and after a restart. For every later block its answer 'expected next sequence 1' is counted as kind rejected (sequencer/service.py:386-389).
These are the steps of test_finding_7_12_14_deterministic_rejection_abandons_pending_block, which does not inspect validator-3.

## R7 (high): A rights fee larger than the hold makes the automatic settle fail, and the failure stops the clock

`protocol/wwaa_services/ledger_node/sequencer/translation.py:626`; relates to original findings 9, 13.

**Reasoning.** Followed the path; no guard found. Established by reading, not run.

- The terms branch of verify_and_plan_envelope (translation.py:1459-1558) never reads rights_dependencies.
- The Terms record (wwaa_core/types/commerce.py:139-169) has no cross-field check relating a rights fee to a hold amount.
- royalty_policy and rights.use_receipt registration (translation.py:1587-1595) accept any enrolled signer and any valid record.
- _plan_due_hold_default (translation.py:607-634) copies dep['fee'] into the supplement whenever a policy and an unused matching receipt exist.
- protocol/wwaa_ledger/handlers/hold.py:156-157 raises JournalError 'fee exceeds the principal being settled'.
- _run_one (translation.py:761-764) and _close_due_at_current_epoch have no handling, so plan_and_apply_clock_advance raises and sequencer/service.py:1247-1256 answers 409 for the whole request.
- The staged metadata is discarded, so the receipt stays unused and every retry fails identically. handlers/clock.py:28 would refuse the tick without the default in any case.

The payee's own HOLD_SETTLE fails on the same fee check, so the only way out is the payee releasing before the limit.

The variant with a fee leaf that is not a spendable account (handlers/hold.py:173-174) follows the same route; I did not trace _build_royalty_weights end to end for it.

No test has a fee above the hold amount.

**Scenario.** 1. Sam registers a valid royalty_policy P and a rights.use_receipt R naming P and a BOM digest B.
2. Sam opens terms with one line (amount 1, max_hold_epochs 1, default settle) and rights_dependencies [{royalty_policy_digest P, bom_revision_digest B, fee 2, ...}], against Alex's bond.
3. Clock advance by 1: after the tick the derived HOLD_SETTLE carries fee 2 and apply_settle raises. The answer is 409 'Clock Advance Refused' and the clock stays at 0.
4. Every later advance does the same until Alex releases the hold.

**Smallest fix suggested.** In the terms branch of verify_and_plan_envelope, refuse terms whose rights_dependencies[0].fee exceeds the amount of any hold line. At royalty_policy registration, refuse a policy with a fee-split leaf that is neither a spendable account nor commons:reserve. Ruling 12 says a hold never blocks the clock, so plan_and_apply_clock_advance also needs a defined outcome for a derived default that the journal refuses; today any such refusal stops time.

## R8 (high): A disposition applied before the hold is settled around the slice returns the undisputed principal to the payer

`protocol/wwaa_services/ledger_node/sequencer/translation.py:1189`; relates to original findings new (13).

**Reasoning.** Followed the path; no guard found. Established by reading, not run.

- _plan_dispute_disposition (translation.py:1168-1334) checks: hold open, a slice exists (1189), term_cid, held_amount == frozen_slice (1199), case_cost 0, two party signatures, awards sum to the slice (1286). It never compares hold_row.principal with frozen_slice.
- handlers/hold.py:468-493 (apply_dispose) checks only the frozen account and amount == frozen_slice, then calls resolve_slice.
- wwaa_core/vouch/dispute.py:30-39 and wwaa_core/vouch/holds.py:331-379 (dispose_slice) close the whole hold as 'disposed' with payer = live - payee_principal (line 352). live is the whole hold account: principal plus carry.
- No later check catches it: _move and _budget_terminal pass.

frozen_slice is the same number before and after a settle-around, so the same signed disposition is valid at both times. The envelope has exactly two attestation blocks and no carrier, so whoever holds it chooses when to submit. The payee cannot settle around the slice without the payer's co-signed observation, which makes an early disposition realistic.

This is wrong only for a settle-default hold; for a release-default line the undisputed part goes to the payer anyway.

Tests exercise only freeze, settle, then dispose (test_review1_state_quorum_repro.py:654-870; tests/protocol/journal/test_story.py:262-336). The fix commit also weakened the assertion from state == 'DISPOSED' to state in {'RELEASED','SETTLED'} (confirmed with git diff), and no payout amount is asserted.

**Scenario.** 1. Sam opens hold-act3: 400,000,000, default settle, limit 168.
2. Sam freezes 50,000,000 with dispute.case_intent.
3. Before any settle-around, both sign dispute.disposition {held_amount 50,000,000, awards: sam 50,000,000, release_amount 0}.
4. Sam submits it. HOLD_DISPOSE is final: the payer is credited the whole live hold (400,000,000 plus remaining carry), the payee 0, and the hold is closed.
5. Alex's later HOLD_SETTLE, and the default at the limit, find no open hold. 350,000,000 pinned to Alex went to Sam.

**Smallest fix suggested.** In _plan_dispute_disposition, after the frozen-slice check at translation.py:1189, refuse when hold_row.default_action == 'settle' and hold_row.principal != hold_row.frozen_slice (the undisputed part has not been settled around yet). Put the same check in apply_dispose (protocol/wwaa_ledger/handlers/hold.py:476) so the journal enforces it. Restore the test's exact state assertion and assert the payer and payee amounts.

## R9 (medium): Validators run a registration co-batched with a clock advance after the clock and its defaults, the sequencer before: the block is refused

`protocol/wwaa_services/ledger_node/sequencer/translation.py:2678`; relates to original findings new; 7, 12, 14.

**Reasoning.** Followed both sides; no guard found. Established by reading, not run.

Sequencer:
- A registration ticket mutates staged_meta at its place in the batch (sequencer/service.py:1001-1019).
- A later clock ticket runs plan_and_apply_clock_advance on a clone of that state (service.py:1235-1245), so its derived default sees the receipt.

Validator:
- The proposal carries envelopes and transactions as two separate lists with no relative position (service.py:1318-1319).
- In reexecute_proposal_transactions, the clock branch (translation.py:2678-2716), the default branch (2718-2757) and the bond-loss branch (2759-2788) all advance tx_cursor and continue without touching env_cursor.
- Envelopes are read only when an envelope-backed transaction is reached (2792) or after the last transaction (2908).

So for envelopes [R] and transactions [CLOCK, HOLD_SETTLE]:
- The validator derives the default without R. The payload digest still matches, because the fee is not in the payload.
- journal.apply runs with fee 0 and _apply_and_verify_txs raises 're-executed transaction differs from proposal' (2968-2972).
- All validators reject; service.py:581-594 stores R's operation as REJECTED and the clock ticket gets 409 (service.py:1368-1374).

The expiry variant also holds: registrations are verified against journal.clock() (translation.py:946, 1127-1131, 1444), which is the old epoch on the sequencer and the new epoch on validators.

The docstring at 2652-2654 ('execute in exact block order') is not true for this case. It needs a registration and a clock advance in one linger window (config.py:35, 150 ms), registration first, so medium stands. No test co-batches a registration with a clock advance.

**Scenario.** 1. Policy P is registered. Hold H (default settle, limit L, rights dependency (P, B) with fee F) is open and the clock is at L-1.
2. Within one 150 ms batch, a rights.use_receipt R for (P, B) arrives first and a clock advance of 1 second.
3. Sequencer block: envelopes [R], transactions [CLOCK, HOLD_SETTLE with the fee split].
4. Each validator runs CLOCK, derives the default without R (no fee) and rejects with 're-executed transaction differs from proposal'.
5. The block is abandoned: R's operation id is stored REJECTED and the clock request gets 409 'Block Rejected'. If the clock is retried before R is sent again under a new id, H settles with no fee.

**Smallest fix suggested.** In SequencerService._process_batch, process the batch's clock tickets before its other tickets (a stable partition of remaining_tickets). The sequencer's order then matches what reexecute_proposal_transactions does: clock and derived transactions first, envelopes in list order. Correct the docstring at translation.py:2652-2654. The alternative is to carry each envelope's position among the transactions in the proposal, which is a contract change.

*Also reported as:* Validators apply registration envelopes after clock ticks that the sequencer applied them before, so a registration co-batched with a clock advance gets the block rejected (`protocol/wwaa_services/ledger_node/sequencer/translation.py:2908`).

*Its scenario.* 1. Epoch E. A registration envelope (observation, use receipt, royalty policy or mandate) whose signed window ends at E+24 is posted. 2. Inside the same linger window, after it, the operator posts advance_clock(hours=72). 3. Sequencer verifies the registration at E and stages 72 ticks; proposal = envelopes [R], transactions [72 x CLOCK_ADVANCE]. 4. Each validator applies the 72 ticks, then verifies R at E+72: VALIDITY_EXPIRED, accepted=false. 5. Three rejections: block abandoned, clock advance answered 409, registration recorded REJECTED. Two valid requests are refused.

*Also reported as:* Validators verify co-batched registrations after the block's clock ticks, at a different epoch than the sequencer (`protocol/wwaa_services/ledger_node/sequencer/translation.py:2908`).

*Its scenario.* 1. Ledger at epoch E. An enrolled account submits a single-signature obs.statement (or a royalty_policy) whose signed context expires_at = E.
2. Within the same batch window the clock runner requests a 1 h advance.
3. The sequencer verifies the registration at E, applies the tick, and proposes one block.
4. Each validator applies CLOCK_ADVANCE first and verifies the registration in the trailer at E+1: VALIDITY_EXPIRED. Two rejections abandon the block; the registration is REJECTED and the clock request gets 409 'Block Rejected'.

## R10 (medium): The time-limit default settles a rights-dependent line with no fee split when no unused receipt exists, a settlement the direct path refuses

`protocol/wwaa_services/ledger_node/sequencer/translation.py:623`; relates to original findings new (9, 13).

**Reasoning.** _plan_due_hold_default builds the fee supplement only if the policy is registered, a matching receipt exists, and its utilization event is unused (translation.py:609-634). Otherwise supplement stays None. canonical_supplement treats None as {} (handlers/supplements.py:46), and _project_hold_settle returns fee 0 (88-89). _fee_split then pays the whole exhausted principal to the payee (handlers/hold.py:154-155). The validator's matching branch (2741-2748) builds the same tx with supplement None and signs. The direct payee settle refuses in exactly these cases with ROYALTY_NO_UTILIZATION_EVENT (1854-1863). In the Act 2 test the payee (alex) registers the use receipt (test_review1_state_quorum_repro.py:291), so by default the payee decides whether one exists. Any enrolled account can register a rights.use_receipt with no further check (translation.py:1592-1595), so a rights holder or the payer could pre-empt this by registering one. Absent that, the pinned fee goes to the payee. No test lets a rights hold reach its limit.

**Scenario.** 1. Sam's signed terms pin a hold with default_action settle and a rights_dependencies entry with fee F.
2. No unused rights.use_receipt for that policy and BOM revision is registered.
3. The payee does not settle. At limit_epoch the ledger plans HOLD_SETTLE with supplement None, and validators agree.
4. The journal settles the full principal to the payee with fee 0; F never reaches the rights holders.

**Smallest fix suggested.** In _plan_due_hold_default, when rights_dependencies is non-empty and the policy is registered, always build the supplement from the pinned dep['fee'] and the policy weights, marking the receipt's event used only if an unused one exists. If the policy is not registered, fall back to HOLD_RELEASE to the payer rather than settling with fee 0.

*Also reported as:* The automatic settle drops the rights fee pinned in the terms when no unused receipt is found (`protocol/wwaa_services/ledger_node/sequencer/translation.py:624`).

*Its scenario.* 1. Sam opens terms with a hold (default settle, limit L) and a rights dependency (P, B) with fee F. P is registered; no use receipt for (P, B) is.
2. Alex sends nothing. A HOLD_SETTLE instruction would be refused with ROYALTY_NO_UTILIZATION_EVENT.
3. The clock reaches L. The derived HOLD_SETTLE has no supplement, and Alex is credited the full principal. The licensors and commons receive nothing of F.

## R11 (medium): The settle slot is inferred from slot order by a stand-in, not named on the hold line, so an observation the terms did not name can settle a line

`protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:55`; relates to original findings 3.

**Reasoning.** Followed the path; the code does what the claim says. Established by reading, not run.

- _HOLD_LINE (wwaa_core/types/commerce.py:76-83) has no settle_slot, and _validate_record (wwaa_core/types/model.py:218-221) rejects unknown fields. The explicit branch at sequencer/_pending_contract.py:47-52 is therefore unreachable.
- Every settle-default line resolves to observation_slots[0] (line 55); a release-default line resolves to None.
- translation.py:1780-1809 then accepts any unconsumed co-signed observation whose subject is the term id and whose slot is that first slot.
- The hold id comes from the payee's instruction, so with two settle-default lines under one terms record the payee picks which line the observation settles.

What limits it:
- This is a labelled stand-in for a contract gap, which ruling 9 allows, and the module docstring states the first-slot rule.
- The payer writes the terms (slot order) and co-signs every observation, and each observation settles one hold only.
- Every fixture declares one slot or none (tests/protocol/ledger_service/conftest.py:517).

So the effect is confined to terms shapes nobody uses today, and medium is the upper bound. The stand-in is still looser than ruling 12's per-line binding and looser than it needs to be. test_finding_3_observation_bound_to_hold_slot_and_consumed_once uses a single declared slot.

**Scenario.** 1. Sam opens terms with observation_slots ['poc:arrival', 'poc:completion'] and one settle-default stay line.
2. Both parties co-sign an arrival observation (subject = term id, slot poc:arrival).
3. Alex sends HOLD_SETTLE for the stay line citing it. resolve_hold_settle_slot returns 'poc:arrival' and the settle is final at arrival rather than completion.

**Smallest fix suggested.** Until terms.holds[] carries settle_slot, make resolve_hold_settle_slot return a slot only when the binding is unambiguous: exactly one declared slot and exactly one settle-default line in the terms. Otherwise return None, so the line closes by its default, a release or a disposition, as ruling 12 says for a line without a slot. Act 1 (one slot, one settle-default line) is unchanged.

*Also reported as:* The settle slot is inferred from default_action and slot order, not named on the hold line, so the binding ruling 12 requires is not in anything the parties signed (`protocol/wwaa_services/ledger_node/sequencer/_pending_contract.py:55`).

*Its scenario.* 1. Terms declare observation_slots [poc:checkin, poc:completion] and a stay line with default_action settle.
2. At check-in, payer and payee co-sign an observation with subject = term id and slot poc:checkin (the node's OBSERVE always uses slots[0]).
3. The payee submits HOLD_SETTLE on the stay line citing it. resolve_hold_settle_slot returns poc:checkin and every guard passes; FINAL. The stay is paid at check-in, before completion.

## R12 (medium): A storage failure while a validator stages or copies a final block is not caught: it answers 500, cannot advance, and health stays ok

`protocol/wwaa_services/ledger_node/validator/service.py:714`; relates to original findings 16, 17, 22.

**Reasoning.** Verified by reading only (no tests run); I found no guard.

The uncaught path:
- `stage_pending_final` (:714) and the replica backup (:721) sit in a `try` whose only handler is `except (TranslationRejected, JournalError, ValueError)` (:722).
- `JournalError` and `TranslationRejected` derive from `Exception` (protocol/wwaa_ledger/journal.py:41, sequencer/translation.py:72). A `sqlite3.OperationalError` is none of the three.
- `stage_pending_final` re-raises after ROLLBACK (protocol/wwaa_services/ledger_node/validator/store.py:258-260).
- The app has handlers only for LedgerProblemError, NotImplementedError, RequestValidationError and StarletteHTTPException (protocol/wwaa_services/ledger_node/contract.py:890-910), and the logging middleware only records status 500. The request ends as HTTP 500.
- `_replica_error` is assigned only for record_finalized failures (:227, :743) and bind or reconcile mismatches. It is not set here.

Health:
- If staging fails there is no pending row, so `get_healthz` (:302-316) returns ok at the old head, provided reads still work (disk full; with a hard I/O error healthz may itself fail).
- If the backup fails the pending row exists, so healthz is degraded only until the next request. That request's `_ensure_genesis_locked` runs `_reconcile_pending_final_locked`, which sees journal == head, deletes the row and sets `_replica_error = None` (:235-248).
- The sequencer's own catch-up ends with a proposal retry, so the validator is back at ok after every block.

Sequencer side: the 500 becomes a LedgerClientError (contract.py:289), swallowed in `_send` (sequencer/service.py:412) and ending `_catch_up_validator` (:357-358). The retried proposal is answered 'expected next sequence N' and counted as kind rejected (:386-389).

What the fix did close: nothing is written before staging, so the replica is not stranded and the validator recovers once the fault clears. The permanent-stranding outcome of 16 and 17 is gone.

What remains: ruling 12's 'never reports healthy while unable to advance' is not met for the storage fault that finding 16 itself named, and the validator is treated as a rejecting voter while it lasts.

Test coverage: test_finding_16_17_22_validator_crash_between_writes_recovers_and_healthz_honest injects a failure only into `record_finalized` (tests/protocol/ledger_service/test_review1_state_quorum_repro.py:887-893). Nothing exercises a staging or backup failure.

The smaller genesis case is also as stated: :271-281 raises 503 without setting `_replica_error`, and with `_genesis` None healthz returns ok.

Medium stands: a false health report and a miscounted vote under a storage fault, self-healing, no value effect. Combined with the abandonment rule, two validators in this state reject a block the third signed, which strands the third as in the previous item.

**Scenario.** 1. Validator-2 has voted for block N. Its data volume then becomes full.
2. Final N arrives. `stage_pending_final` raises sqlite3.OperationalError (validator/store.py:258-260). The except at validator/service.py:722 does not match, so the request ends as HTTP 500. `_replica_error` stays None and no pending row exists.
3. GET /healthz returns status ok, head N-1.
4. Each later proposal is answered 'expected next sequence N'. Catch-up re-sends final N, which fails with 500 again; the sequencer records kind rejected for validator-2 on every block (sequencer/service.py:386-389).
5. Variant with the replica write failing: staging succeeds, the backup at :721 raises, and healthz is degraded until the next request. That request's reconcile step clears the row and the error (:245-247), healthz is ok again, and the next final fails the same way.

**Smallest fix suggested.** In `ValidatorService.submit_validator_final`:
- Catch `sqlite3.Error` and `OSError` around `stage_pending_final` and the backup (:714-721). Return applied=false with VERIFICATION_UNAVAILABLE and set a 'last final failed' flag.
- Clear that flag only when `record_finalized` succeeds. Do not clear it in the head-matches branch of `_reconcile_pending_final_locked` (:245-247).
- Have `get_healthz` report degraded while the flag is set.
- Have the lag refusal at :409-414 carry VERIFICATION_UNAVAILABLE while the flag is set, so the sequencer counts unavailability.
- In `_ensure_genesis_locked` (:271-281), record the genesis load failure so healthz is degraded.

## R13 (medium): The journal's schema install is not atomic and the reopen guard keys on the first table, so an interrupted first open leaves a data file that never works

`protocol/wwaa_ledger/journal.py:303`; relates to original findings 4, 5.

**Reasoning.** Verified by reading only (nothing executed); I found no guard.

The open path:
- `Journal.open` connects with `isolation_level=None` (protocol/wwaa_ledger/journal.py:293-297), so the connection is in autocommit mode.
- It runs `connection.executescript(SCHEMA_SQL)` only when `ledger_clock` is absent from sqlite_master (:300-304).
- protocol/wwaa_ledger/sql/schema.sql has no BEGIN/COMMIT, so each statement commits on its own. `CREATE TABLE ledger_clock` is the first statement (line 17), the clock row is inserted at line 22, tables run to line 136 and the four triggers to line 162.
- A file left after any statement past the first is treated as complete on every later open.
- Both services open their journal this way: `open_threadsafe_journal` (protocol/wwaa_services/ledger_node/sequencer/translation.py:401-407) only forwards to `Journal.open`.

Nothing repairs a partial file:
- `clone_journal_in_memory` (translation.py:410-414) installs the full schema in memory and then overwrites it with a backup of the file. Staged copies, and the file after each final, keep the partial schema.
- `Journal.verify()` would detect missing triggers (`_assert_triggers`, journal.py:573-586), but the ledger node calls only `verify_conservation()`. The trigger-less case is silent in the service.
- The two side stores use CREATE TABLE IF NOT EXISTS and are unaffected.

This is the reviewer-suggested check from findings 4 and 5 and nothing more. Ruling 12 says the sequencer and every validator restart on their existing data.

Test coverage: the two tests reopen only fully created files (tests/protocol/journal/test_review1_journal_repro.py:172, tests/protocol/ledger_service/test_review1_state_quorum_repro.py:103).

Reach is narrow: the process must die, or the script must fail (for example disk full), during the roughly 28 separately committed statements of the very first open. No chain data exists yet and deleting the file cures it. That puts it at the bottom of medium.

One correction to the reported detail: when the stop falls right after the first statement, every other table is missing too, so the first error may be 'no such table' rather than 'ledger clock is missing'. The outcome is the same.

**Scenario.** 1. First start of the sequencer or a validator on an empty data directory. `Journal.open` runs the schema script in autocommit mode.
2. The process is killed, or a statement raises, after `CREATE TABLE ledger_clock` (schema.sql:17) and before the last trigger (schema.sql:158-162).
3. Restart on the same directory: the guard at journal.py:300-303 finds `ledger_clock`, skips the script and returns a Journal.
4. Outcome by stopping point:
- Stopped among the tables: the first apply raises 'no such table' (or 'ledger clock is missing'). The sequencer's `start()` fails on every start; a validator can never vote.
- Stopped among the triggers: the service runs with no UPDATE/DELETE refusal on transactions or postings, and nothing reports it.

**Smallest fix suggested.** In `Journal.open` (protocol/wwaa_ledger/journal.py:303-304), install the schema in one transaction: run `BEGIN IMMEDIATE;` + SCHEMA_SQL + `COMMIT;`, with a ROLLBACK on exception. An interrupted first open then leaves an empty database and the next open installs the schema again. Optionally also key the guard on the last object the script creates (trigger `postings_no_delete`) or a `PRAGMA user_version` set inside that transaction, so a partial file from an older build is refused rather than accepted.

## R14 (low): The state digest's docstring says it covers all decision-relevant metadata; two fields later decisions read are left out

`protocol/wwaa_services/ledger_node/sequencer/translation.py:266`; relates to original findings 7.

**Reasoning.** The hashed document (translation.py:273-304) has no account_policy_states and no last_external_update key (nor genesis_update_digests). Both are read by later decisions: last_external_update in the predecessor check of a policy update (translation.py:2383-2394), account_policy_states for policy_epoch and active_policy_root in the envelope snapshot (:311-321), the co-signature check (:1016), the mandate registration check (:1122, 1133) and the mandate resolution (:1473-1480). replica_substates adds only the journal compartments and this registry digest (:392-396); the journal's policy compartment (wwaa_ledger/state.py:130-144) hashes the journal's policy rows, not the metadata copy and not last_external_update. I also found no code path that makes these two fields differ between replicas today (both are written only by apply_policy_plan_metadata from block data, translation.py:2620-2632, and by the identical checkpoint-digest patch on both sides), so this is a docstring and ruling-12 coverage claim the code does not support, not a live fault. Low stands.

**Scenario.** Any defect or storage fault that changes last_external_update[account] or the metadata copy of a policy state on one replica leaves every compartment digest unchanged, so that replica keeps signing blocks; the difference surfaces only when a later auth.policy_update (predecessor check) or envelope check is accepted by some replicas and refused by others.

**Smallest fix suggested.** Add account_policy_states and last_external_update to the document hashed in ReplicaMetadata.state_digest (or narrow the docstring to the fields actually covered).

## R15 (low): Unauthorised-operation tests mostly assert a status and reason code, not that no state changed

`tests/protocol/ledger_service/test_review1_auth_repro.py:523`; relates to original findings 1, 2.

**Reasoning.** test_finding_3 attacks A and B (lines 497-569) target act1-secondary, which is a release-default line in conftest.py:510. Both are stopped by the no-settle-slot guard (translation.py:1780-1785) before the consumed-once, subject and slot checks (1792-1808). The tests assert status REJECTED and hold state OPEN with no reason code. The docstring (line 366) says reuse 'on act1-secondary or T2 is refused', but the body has no second terms. No test in tests/protocol/ledger_service or tests/protocol/journal asserts NONCE_REPLAY or SLOT_MISMATCH. In test_finding_11 the swapped replay (887-906) is sent while the bond is still frozen. Without the dedupe guard (translation.py:2167-2173) the swapped evidence has a new digest and so a new decision, and its BOND_FREEZE would still fail with 'bond cover is already frozen' (handlers/bond.py:229-230). The test therefore passes without the guard it is named for, and no replay is tried after the slash. The ledger-only loop (257-258) asserts status and GRANT_RESTRICTED only. Correction to the claim's last sentence: the fix commit did change some assertions. For example, hold-act3 'DISPOSED' became state in {RELEASED, SETTLED}, because DISPOSED is not a state the hold view can return. The unfreeze case moved into the loop. None of these changes weakens a check in this group. Severity low: test names and docstrings claim coverage the bodies do not give.

**Scenario.** 1. Delete the consumed-once, subject and slot checks at translation.py:1792-1808: test_finding_3_observation_bound_to_hold_slot_and_consumed_once still passes, because both attacks are on a release-default line and stop at 1780.
2. Delete the equivocation dedupe at translation.py:2167-2173: test_finding_11_equivocation_requires_bodies_and_deduplicates still passes, because the swapped replay is refused by the journal's already-frozen check.

**Smallest fix suggested.** In test_finding_3, add a reuse of the consumed observation on a second settle-default hold (a second terms T2) and a wrong-slot observation, asserting NONCE_REPLAY or SLOT_MISMATCH and unchanged balances. In test_finding_11, resubmit the swapped evidence after the slash, assert COORDINATE_ALREADY_SIGNED, and assert the bond is not frozen again.

## Judged closed

Original findings each reviewer judged closed, with the guard and the test it named (the reviewer's words).

- 9 and 13.A, exact scenario only (settle-default hold reaches its limit with no co-signature, multi-hour advance): guard protocol/wwaa_services/ledger_node/sequencer/translation.py:783-789 with :564-688, validator side :2718-2757; test test_finding_9_13_time_limit_defaults_claim_window_and_dispose (part A). The test asserts only the final hold states and alex +50,000,000; it does not assert the principal, decision_ref, position in the block, the release amount or any demurrage figure. Findings 9 and 13 as a whole are PARTLY: see findings 1, 2 and 4.
- 13.C (payer release after the claim window): guard translation.py:1919-1940; same test (part C) asserts NOT_YET_VALID before the window, then FINAL and state RELEASED. The window is counted from the hold's opening epoch, as the reviewer suggested and the fixture (96) assumes.
- 13.B, disposal route only (a frozen slice can now be disposed by a two-signature disposition): guard translation.py:1179-1183 and :1259-1266; same test (part D) asserts one signature REJECTED and two FINAL. The state assertion was loosened in the fix commit from == 'DISPOSED' to in {RELEASED, SETTLED} and no payout amount is asserted. The clock part of 13.B is not closed (finding 1) and the route has a new defect (finding 3).
- 8 and 10: guard translation.py:1997-2004 (payee signature only; meta.decision_holds is never written anywhere, so the decision alternative authorises nothing); test test_finding_8_10_breach_refund_refuses_unrelated_decision asserts PRINCIPAL_MISMATCH and the hold still OPEN. Only the payer is tried as signer, not a third account.
- 3, hold-transition part: guard translation.py:1775 (payee only), :1780-1786 (slot), :1792-1799 (consumed once), :1800-1804 (subject is the hold's term id), :1826-1833 (re-verified at the current epoch), :1834-1835 (marked consumed); test test_finding_3_observation_bound_to_hold_slot_and_consumed_once. The test asserts less than the finding needs: both reuse attempts target the release-default line and are refused at :1781 (no slot) with only status REJECTED asserted, so the consumed-once guard and the cross-terms subject check (step 3 of the finding) are never exercised. Slot stand-in: finding 8.
- Checks that passed, by reading: two holds due in one step are ordered deterministically (protocol/wwaa_ledger/journal.py:368 ORDER BY hold_id; validators follow the proposal order and match by payload digest); a multi-epoch advance ticks one epoch at a time, so a default runs at exactly limit_epoch with demurrage computed there (translation.py:797-831); nothing reaches the durable journal before quorum (sequencer/service.py:606-620) and a retried block replays stored results instead of applying twice (wwaa_ledger/apply.py:214-215); the frozen-bond loss zeroes the frozen account in one step so it cannot repeat per tick; tests/fixtures/contract/golden_numbers.json is unchanged against main (git diff main -- tests/fixtures/contract/ is empty).
- Method: everything above is from reading the code and git history; no test or container was run, as instructed.
- 23: guard protocol/wwaa_services/ledger_node/validator/service.py:163-175 (active key must equal the key genesis names for this validator; raised at construction through :121 when genesis exists, otherwise every proposal and final is refused with 503 and healthz is degraded) plus validator/store.py:199-218 (vote store pinned to genesis digest and key id). Test: test_finding_23_validator_refuses_mismatched_genesis. It exercises only the key-versus-genesis branch; the vote-store binding branch (store.py:207) has no test although the docstring names it. Ruling 12's sentence is met. The review's own scenario (data directory wiped, keys kept, sequencer data wiped) still lets the same key sign a second history, because the binding lives in the wiped directory; the ruling does not require closing that.
- 24: guard protocol/wwaa_services/ledger_node/validator/keystore.py:84-88 (any group or other mode bit raises PermissionError, no chmod) and :101-105 with :164-167 (no key is generated when a public record or the genesis file exists). Test: test_finding_24_keystore_refuses_loose_mode_and_silent_remint (asserts PermissionError on 0644 and FileNotFoundError when the key is missing and the public record exists; the genesis-exists branch is not exercised). Not required by the ruling: a present but different key file is not compared with the existing public record, which keystore.py:197 rewrites on every start, before the service's genesis check.
- 25: guard protocol/wwaa_services/ledger_node/config.py:39-65 (ipaddress.ip_address; unspecified and IPv4-mapped unspecified refused; anything that is not a literal address refused), applied at :95, :145-147 and :176. Test: test_finding_25_wildcard_bind_equivalent_spellings_refused (seven spellings at function level plus parse_address_port('tcp:0:7200'); the config classes are covered only by the older test for 0.0.0.0 and ::). There is no check that the sequencer listener and the hooks listener differ: SequencerConfig.__post_init__ (:144-157) accepts the same address and port for both, which fails only at bind time. Ruling 12's text in docs/design/RULINGS.md states no port rule.
- NOTE, not a closure (16/17/22 crash-point walk, validator/service.py:714-741): (a) crash before staging: nothing written, the redelivered final re-executes the stored proposal. (b) After the pending_final row, before the replica copy: restart finds journal == head and deletes the row (:245-247); the final is re-applied on redelivery. (c) After the replica copy, before record_finalized: restart finds journal == staged manifest and writes head, metadata and the row delete in one transaction (:217-233, store.py:296-313). (d) After record_finalized: complete. A registration-only block changes no journal digest, so point (b) takes branch (c); that is still correct because the row is staged only after quorum verification. Staging happens only after verify_checkpoint and the stored-vote match (:596-655), so replica state for a block that never finalised cannot arise. The copy into replica.sqlite3 is one SQLite transaction, so the 'matches neither' branch needs real corruption.
- NOTE, not a closure (vote intent before signing): holds on every path. The only signing call is validator/service.py:535, after record_vote_intent at :507 (committed with synchronous=FULL, store.py:95, 129-151). The recovery path (:208-256) never signs. Vote rows are never deleted, so a second body at a signed slot is refused before and after restart (:379-394, store.py:135-139). A validator can hold a signature for a slot it has no replica state for (block signed, then abandoned); it cannot sign a different body there, but see finding 1 for what that costs.
- NOTE (timeout default): the 5000 to 25000 ms change is only InProcessLedger's default (protocol/wwaa_services/ledger_node/core.py:86) and the test rig wrapper (tests/protocol/ledger_service/conftest.py:135). The deployed default is unchanged at 10000 (config.py:36); deploy/compose.protocol.yml sets 20000. For operations the wait is still capped by the request's wait_ms (default 5000, sequencer/service.py:1581-1585), so the longer value applies only to block 0, clock-hook blocks and pending retries. No test was run. By reading, none of this group's tests waits on the timeout; whether the multi-hour clock tests would exceed 5 s without the change could not be established.
- 6: guard protocol/wwaa_services/ledger_node/sequencer/service.py:960 (one operation_id and one Idempotency-Key per batch) and :1025 (a replayed apply is refused; validators the same at sequencer/translation.py:2962); test test_finding_6_cobatched_duplicate_op_does_not_halt_chain (asserts one FINAL, one 409 and that the next block commits; the two envelopes are re-signed, so the byte-identical duplicate branch at :972 and the journal row count are not asserted)
- 15: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:2812 (unsigned key/keyset envelopes are scoped to the next policy carrier; a rebind gets no keyset and :2821 refuses one); test test_finding_15_two_policy_updates_including_rebind_in_one_block (asserts both FINAL in block 1)
- 18: guard protocol/wwaa_services/ledger_node/sequencer/service.py:1588 (await_finality is no longer read; every operation goes through _enqueue_and_wait; FINAL and ACCEPTED records are written only in commit_finalized_block at :767; replay and pending-block paths return stored records only); test test_finding_18_await_finality_false_is_durable_immediately (asserts FINAL and the status route; no quorum-failure or restart variant)
- 21: guard protocol/wwaa_services/ledger_node/sequencer/service.py:371 and :475 (malformed answer is no vote), :502 (expected_slot_id checked per vote), :531 (finalisation error becomes UNAVAILABLE); test test_finding_21_bad_validator_reply_and_wrong_slot_vote_do_not_abort_quorum
- 26: guard protocol/wwaa_services/ledger_node/sequencer/service.py:510 (250 ms bounded wait after the threshold, stops at three votes); signatures are outside body_digest (protocol/wwaa_ledger/checkpoint.py:437), so the count never changes the next block's previous-digest or the history root; test test_finding_26_healthy_cluster_records_three_signatures (passes only if the third vote arrives inside the wall-clock grace)
- 1: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:1635-1657 (BOND_RELEASE only for the signer's own bond to its own spendable, refused while frozen or while an open hold names the bond), second check protocol/wwaa_ledger/handlers/bond.py:184-201; tests test_finding_1_2_direct_bond_release_and_unfreeze_refused (REJECTED, PRINCIPAL_MISMATCH, bond_free:alex unchanged) and test_finding_1_2_journal_ownership_checks. Release-while-frozen is not exercised.
- 2: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:1715-1726 (BOND_FREEZE, BOND_UNFREEZE, BOND_SLASH, BOND_POST, DECISION_RECORD, ISSUE_FIXTURE from an account refused GRANT_RESTRICTED), 1682-1691 (sweep only own spendable to commons:collector), 1728 (anything else UNTYPED_PROPOSAL); journal layer protocol/wwaa_ledger/handlers/bond.py:82-88, decision.py:26, sweep.py:41 and 54; tests test_finding_1_2_direct_bond_release_and_unfreeze_refused and test_finding_1_2_journal_ownership_checks. The service test asserts status and reason code only for these cases.
- 8: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:1997-2004 (payee signature, or payer citing a decision that names the hold; decision_holds is never populated, so in practice payee only, which is stricter than the ruling); test test_finding_8_10_breach_refund_refuses_unrelated_decision (REJECTED, PRINCIPAL_MISMATCH, hold still OPEN; payee refund FINAL).
- 10: same guard as 8, protocol/wwaa_services/ledger_node/sequencer/translation.py:1997-2004; test test_finding_8_10_breach_refund_refuses_unrelated_decision.
- 11: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:2151-2165 (both registered bodies required and passed to verify_equivocation_evidence) and 2169-2174 (one finding per key and unordered pair of body digests); test test_finding_11_equivocation_requires_bodies_and_deduplicates. The no-bodies case asserts NOT_MECHANICAL; the replay case asserts only REJECTED while the bond is still frozen, so the test does not prove the dedupe guard (the code has it).
- 19: guard protocol/wwaa_services/ledger_node/sequencer/translation.py:2480-2484 (client.rebind refuses any caller new_keyset; keyset rebuilt by the ledger at 2494-2505; new key records are bound by content digest at 2401-2403) and 2821-2825 (validator refuses a keyset envelope before a rebind); test test_finding_19_rebind_refuses_unsigned_new_keyset (HTTP 400/403/422 and cold root unchanged).


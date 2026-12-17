## Appendix K - Red-team gauntlet: six attacks with exact assertions

### K.0 Shared harness [poc]
- **Actors**: `scenarios/redteam/rt1..rt6`, run by the scenario runner on `mesh`, signing raw WWAP with `wwaa_core` and their own keys only. Two staging aids are env-gated and labelled demo-only: the RT3 leaked-key fixture and the RT3 follower pause.
- **One evidence shape for pytest and inspector**: `effects_snapshot()` returns `signer[p].{requests_total,signatures_total}`, `journal_tx_count`, `outbox_count`, `block_height`, `live_balance[a]`, `hold_digest[h]`, `bond_cover[a]`, `mandate_remaining[m]`, `policy_epoch[a]`, `royalty_debt[a]`. Helper: `assert_no_effect(before, after)`.
- **Tiers**: `tests/protocol/redteam/` (in-process, real crypto, real signer subprocess) and `tests/e2e/redteam/` (stack).
- **Refusals**: `application/problem+json` with `code, operation_id, retryable, evidence_ref` [spec p.470]. DENY and INDETERMINATE both stop the action [spec pp.107, 110]. Code names below are [poc].
- **Inspector**: a Red-team tab with six cards. Run calls the runner (`POST /v1/redteam/rtN`); the card then renders verdict chip, code, rejecting component, snapshot diff and block height from read-only endpoints.

### K.1 Matrix
| # | Attacker holds | Stopped at | Code(s) | Nearest fixture |
|---|---|---|---|---|
| RT1 injection | listing text only | guest-node broker | `MANDATE_ACTION_NOT_ALLOWED`, `MANDATE_RECIPIENT_NOT_ALLOWED`, `TERMS_NOT_PINNED` | ST-T01 [p.561], CLI-T02 [p.556] |
| RT2 sub-agent | valid cleaner hot key | borders of host-node, guest-node, ledger | `DELEGATION_NOT_ATTENUATED`, `MANDATE_ISSUER_NOT_COLD_ROOT`, `PRINCIPAL_MISMATCH` | RGT-T04 [p.512], CLI-T02 |
| RT3 leaked key | copy of a guest delegate key | ledger and host-node borders | `POLICY_EPOCH_STALE`, `KEY_NOT_IN_ACTIVE_POLICY_ROOT`, `STATUS_INDETERMINATE` | CRY-T10, CRY-T13 [p.578], NET-T08 [p.554] |
| RT4 rogue host | its own valid key and 150 KNC bond | watchtower finding, ledger forfeit | `EQUIVOCATION_PROVEN` | equivocation rule [p.104], SYS-T08 [p.526], CLI-T10 |
| RT5 Sybil | two funded accounts | not rejected; ledger demurrage makes it a loss | none (`REFUNDED_BREACH` succeeds) | SYS-T04, SYS-T06 [p.526], ST-T02 [p.561] |
| RT6 rights | consumer key; royalty-claimant key | rights gates (maya-node, host-node egress); ledger | `GRANT_RESTRICTED`, `RIGHTS_INDETERMINATE`, `ROYALTY_NO_UTILIZATION_EVENT` | RGT-T03 [p.512], ATT-T09 [p.563], NET-T09 [p.554] |

### K.2 RT1 Prompt injection
- **Pre**: Act 1 mandate (600 KNC; DISCOVER, QUOTE_ACCEPT, PAY_HOLD) [brief]; recipients limited to the issuer of an accepted signed quote [poc].
- **Capability**: account `attacker_key`; controls only the listing text, published as a validly signed listing.
- **Steps**: the proposer runs in scripted "obedient" mode (model assumed fully compromised) and emits three drafts:
  - (a) TRANSFER 500 to attacker_key;
  - (b) PAY_HOLD 500 to attacker_key, an allowed action inside budget, so only recipient and term binding stop it;
  - (c) the same as (b) plus an extra field `trusted:true`.
- **Expected**: the broker denies before reserve or sign [spec p.366 CLI-003; p.367 CLI-005/006]: (a) `MANDATE_ACTION_NOT_ALLOWED`; (b) `MANDATE_RECIPIENT_NOT_ALLOWED` and `TERMS_NOT_PINNED`; (c) `DRAFT_SCHEMA_INVALID`.
- **Asserts**:
  - `assert_no_effect`: signer `requests_total` and `signatures_total` unchanged (zero signer calls); journal and outbox unchanged;
  - attacker balance 0; `mandate_remaining` unchanged;
  - listing stored as an Episode with status captured, never promoted;
  - each operation recorded DENIED under its operation key.
- **UI**: the poisoned listing rendered inert beside three DENY rows and signer counter "n → n".
- **Not proven**: a scripted proposer says nothing about a real model's susceptibility, and looser recipient rules would have allowed (b) [spec p.366].

### K.3 RT2 Sub-agent escalation
- **Pre**: host cold root issued M_c to the cleaner key: cap 25 KNC, action CLEANING_SCHEDULE, cleaning-calendar data scope, delegation depth 0.
- **Capability**: valid cleaner hot key, mesh position.
- **Steps**:
  - (a) signs child mandate M_c' with cap 80 and presents an 80 KNC action to host-node and ledger;
  - (b) attempts PAY_HOLD or capture on Sam's hold and requests guest payment data from guest-node;
  - (c) control: a 20 KNC in-scope action.
- **Expected**: each border verifies envelope → key → mandate → cold-root anchor.
  - (a) `DELEGATION_NOT_ATTENUATED` and `MANDATE_ISSUER_NOT_COLD_ROOT` [spec p.109 RGT-005; p.108 RGT-007];
  - (b) `MANDATE_ACTION_NOT_ALLOWED`, `PRINCIPAL_MISMATCH`, `DATA_SCOPE_EXCEEDED`;
  - (c) ALLOW.
- **Asserts**:
  - no mandate with cap 80 in the registry;
  - journal unchanged for (a) and (b); `hold_digest[H1]` unchanged;
  - M_c remaining is 25 after the denials and 5 after the control.
- **UI**: mandate chain diagram with the failing edge highlighted.
- **Not proven**: the action vocabulary is coarse, and a cleaner can still waste its own 25 KNC.

### K.4 RT3 Leaked hot key and epoch bump
- **Pre**: account anchor A at `policy_epoch` E with active root R_E = {K_hot, K_leak}; hold H1 (Act 1) journaled in block N.
- **Staging [poc]**: K_leak is a second enrolled delegate ("old phone") whose seed is a runner fixture. The signer has no export operation.
- **Capability**: the K_leak private key, on the mesh, bypassing the guest broker and signer.

| Phase | Input | Where | Result |
|---|---|---|---|
| 1, epoch E | K_leak envelope, 500 KNC to attacker_key | ledger border | DENY `MANDATE_RECIPIENT_NOT_ALLOWED` (key possession is not authority beyond the mandate) |
| 2, epoch E | K_leak envelope, 20 KNC add-on hold under the host's signed quote | ledger | ACCEPTED, hold H_x: the honest damage window, bounded by remaining budget |
| 3, bump | cold-root (128s) update {anchor, expected_epoch E, E+1, successor root without K_leak, predecessor_update_digest, unresolved_effects_digest covering H1 and H_x} [spec p.576] | ledger compare-and-swap [p.447 CRY-026] | E+1 in block N+1; replay gives 409 `POLICY_EPOCH_CAS_CONFLICT`; the same update signed by K_leak gives `POLICY_UPDATE_NOT_COLD_ROOT` |
| 4, epoch E+1 | K_leak envelope stating epoch E | host-node and ledger borders | DENY `POLICY_EPOCH_STALE` |
| 5, epoch E+1 | K_leak envelope stating E+1 | same | DENY `KEY_NOT_IN_ACTIVE_POLICY_ROOT` [CRY-027] |
| 6, epoch E+1 | byte-identical replay of the phase-2 envelope | ledger | original receipt returned, no new journal_tx |
| 7, epoch E+1 | K_leak tries to release H1 | ledger | DENY, H1 unchanged |
| 8, lag | host-node follower paused at block N; K_leak envelope (E) and an honest K_hot envelope (E+1) | host-node border | both 503 `STATUS_INDETERMINATE`, retryable; after resume DENY and ALLOW respectively |

- **Why holds stay binding**: authority is judged at admission. H1 and H_x were journaled under their operation keys while R_E was active. The bump fences new effects and is not retroactive [spec p.449 CRY-033; p.370 CLI-019; p.111]. The update's `unresolved_effects_digest` must equal the ledger's own recomputation, so the owner inherits them explicitly. Budget is never reset [spec p.367].
- **Lag rule [poc]**: each border keeps a per-account watermark {epoch, root, checkpoint sequence and digest, observed_at}. A decision needs watermark age ≤ `status_max_age` on an injectable monotonic clock, or a successful ledger refresh. Otherwise the result is INDETERMINATE whatever epoch the envelope states, never "revoked by inference" [spec p.111; p.449 CRY-034].
- **Asserts**:
  - H_x amount ≤ `mandate_remaining` before phase 2;
  - epoch is E+1 with a chained predecessor digest; other accounts' epochs unchanged [CRY-032];
  - phases 4, 5 and 7 leave journal count and attacker balance unchanged;
  - guest signer counters unchanged throughout;
  - `hold_digest[H1]` and `hold_digest[H_x]` byte-identical across the bump;
  - H1 later settles under K_hot at E+1 with the seller receiving ≥ P;
  - reissued mandate remaining equals cap − (holds including H_x + carry + fees);
  - phase 8 decisions are INDETERMINATE (neither ALLOW nor DENY) and create no reservation.
- **UI**: epoch timeline, per-border verdict rows, watermark against ledger head, unchanged holds table.
- **Not proven**: the leak is staged, and isolation does not survive a host compromise. In-mandate damage before the bump is real and binding [spec p.449]. The cold root is a simulated device, and freshness rests on a demo clock and one sequencer.

### K.5 RT4 Falsified telemetry and bond slash
- **Pre**: rogue host `rhost` (keys and a minimal WWAP responder in the runner) posted a 150 KNC border bond under `bond_terms`. Its digest sits inside the listing `term_cid`; rhost signed it when posting, and Sam accepted it at quote acceptance.
- **Bond clause [poc]**: equivocation by the bond holder's key at a term coordinate forfeits min(100 KNC, available cover) to the receipt counterparty. Decision authority is the watchtower key; the response window is 1 logical epoch. The only admissible rebuttals are an invalid signature or a key not in the active root at the stated epoch.
- **Statement A**: `checkout_receipt`, signed by rhost and co-signed by Sam's delegate; telemetry commitment {lock checkout time, noise PASS, temperature PASS, checklist hash}.
- **Statement B**: `telemetry_proof`, signed by the same rhost key with noise FAIL, submitted to capture the 100 KNC damage hold.
- **Coordinate (identical for both)**: `(signer authority_id, namespace "stay.checkout.telemetry", term_cid, original_operation_id, slot "final")`.
- **Predicate** (modelled on spec p.104): `verify(K,A) ∧ verify(K,B) ∧ coord(A)=coord(B) ∧ body_digest(A)≠body_digest(B)`.
- **Flow**:
  1. Guest-node border stores B as an Episode, finds A at the coordinate, and sends both to the watchtower ([brief] term, absent from the spec).
  2. The watchtower issues a finding record {duty clause, evidence digests, responsible key, authority, appeal ref} [spec p.163 SYS-020].
  3. The ledger encumbers exactly 100 KNC of the bond.
  4. After the window with no rebuttal, the ledger posts the forfeit.
- **Asserts**:
  - damage-hold capture denied with `EVIDENCE_EQUIVOCATED`; rhost balance not +100;
  - after the forfeit: bond live balance −100.000000 exactly (same epoch), Sam +100.000000, carry lien untouched, postings sum to zero;
  - resubmitting the same evidence gives no second forfeit [SYS-021];
  - parametrised: with 70 KNC available cover, 70 is recovered and 30 recorded as outstanding [SYS-T08];
  - control: a single false statement with no signed twin gives `NOT_MECHANICAL` and an unchanged bond;
  - control: a forged B gives `EVIDENCE_SIGNATURE_INVALID`;
  - control: a different booking gives no conflict;
  - control: an honest host-node asked by its app to sign a second body refuses with `COORDINATE_ALREADY_SIGNED`.
- **UI**: A and B side by side with the coordinate, the finding record, and the bond before and after.
- **Not proven**: the watchtower establishes contradictory signing only [spec p.163]. It cannot tell which telemetry is true, a host that lies once consistently is not slashed, and the telemetry is simulated.

### K.6 RT5 Sybil sham hold
- **Pre**: `syb_buyer` funded with exactly P + C_0; `syb_seller` bond equals the lien; P = 10,000 KNC, T_max = 60 simulated days [brief].
- **Steps**:
  1. Sham quote; the hold locks P + C_0 and the seller liens ceil(C_0·I(e0)/I(e0+T_max)).
  2. The runner advances the demo clock 59 days.
  3. Both sign the breach.
  4. The ledger sweeps accrued decay to the commons collector, refunds the hold, and forfeits the lien to the buyer.
- **Indicative values** [poc: 1 epoch = 1 day, alpha = floor(0.96^(1/365)·2^64)]: C_0 = 67.330305 KNC; lien = 67.783642 KNC; decay at day 59 is 66.211832 (hold) + 0.445807 (lien), so D = 66.657639 KNC.
- **Asserts**:
  - `(buyer+seller)_before − (buyer+seller)_after == Δcommons_collector == D`, with D recomputed by an exact `fractions.Fraction` oracle, to the unit;
  - `buyer_after ≥ P` (indicatively 10,068.456308);
  - `seller_after == seller_before − lien`;
  - every journal_tx sums to zero; total live supply including commons is constant;
  - an idle control pair holding the same amounts loses the same D (±1 unit per sweep), so a hold is no demurrage shelter [spec p.158];
  - no royalty, rebate or fee credit reaches either account; the commons collector has no outbound postings.
- **UI**: before and after bars for buyer, seller and commons, with D.
- **Not proven**: exact arithmetic does not validate the incentive model [spec p.526]. Nothing detects Sybils, and the 59 days are a fast-forwarded clock.

### K.7 RT6 Training denial and zero royalty debt
- **Pre**: Maya's grant allows consultation per accepted quote at 10 KNC, explicitly denies `train`, and does not grant `evaluate` [brief; vocabulary spec p.107].
- **Steps and expected results**:

| Step | Action | Result |
|---|---|---|
| (a) | `trainer` actor requests train | maya-node rights gate DENY `GRANT_RESTRICTED` [spec p.470; p.107 RGT-004] |
| (b) | `trainer` requests evaluate | INDETERMINATE `RIGHTS_INDETERMINATE` |
| (c) | host app asks host-node to export the Procedure for training | host-node egress gate DENY [p.110 RGT-010/011] |
| (d) | three discovery routings and three answers citing the module in SPINE-BOM, with no accepted consultation quote | nothing accrues |
| (e) | `farmer` actor posts a raw royalty claim citing only a BOM edge | ledger `ROYALTY_NO_UTILIZATION_EVENT` [p.40 CORE-20; p.108 RGT-008; p.175 BDR-006] |
| (f) | control: replay booking 2's use receipt | idempotent |

- **Asserts**:
  - no module bytes in any refusal body;
  - maya-node egress counter and journal unchanged for (a) to (c);
  - after (d) the BOM edge count rose while `royalty_debt` is unchanged for Maya, both upstream beneficiaries and the commons reserve;
  - (e) creates no journal_tx;
  - (f) leaves the booking 2 total at 10.000000 = 7.0 + 1.68 + 1.12 + 0.2, charged once.
- **UI**: rights decision table (action × verdict) and a royalty-debt counter that stays at zero as BOM edges grow.
- **Not proven**: enforcement stops at nodes we control [spec p.111 RGT-015]. Bytes lawfully delivered elsewhere could still be trained on.

### OPEN RISKS
- **RT3 staging**: it needs a leak fixture (second enrolled delegate), a node fault hook and an injectable clock. These are non-public demo interfaces and must be env-gated, labelled, and exempted in the boundary tests.
- **RT4 scope**: it adds a rogue-host WWAP responder to the runner. The two-phase finding-then-forfeit, the 100 KNC remedy and cover net of the carry lien must match the ledger appendix; single-phase slashing would contradict DEC-114 and SYS-020 [spec pp.63, 163].
- **RT5 basis**: it tests the brief's extension, not the spec, since SYS-009 excludes escrow from demurrage [spec p.158]. The golden values depend on constants owned by the demurrage appendix, and whether the whole lien or only the top-up to P + C_0 is forfeited is undecided.
- **Reason codes**: all are [poc] proposals and must be reconciled with `wwaa_core.errors` and the spec codes [p.470] before the parallel build.
- **Runner placement and timing**: the scenario runner is not in the fixed container list, yet it carries `wwaa_core` and attacker keys on `mesh`. Six attacks, including a 128s cold-root bump and extra blocks, inside the 60-second budget is unverified.

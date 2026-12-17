## Audit K1 - Money seam

Read in full: both research reports, C, D, E, H, J, K, V (J, K and V arrived late and are included). Money lines only: A, B, G, L, M, N, Q, S, X, checklist. Not seen: Appendix P (absent at the last check). Every figure was recomputed with integer `python3 -c`; the ALPHA_Q self-check passes. Unit u = 10^-6 KNC.

### 1. Contradictions

| ID | Where | Contradiction | Ruling | Text to change |
|---|---|---|---|---|
| K1-01 | C.2, E-07 vs report §3-4, V, J | Only `spendable` decays; holds, liens, bonds, disputed slices exempt | R2: every private kind decays; exempt are `commons:*` and the issuer contra | C.2; E-07 and its test |
| K1-02 | C.7, K.6, H.2 vs report §1, V.1 | C: divmod shares, ceil index, 1/1000 per day (sham 582.637378 KNC); K: daily epochs, `Fraction` oracle | R2: hourly iterated floor index, `{booked, ref}`; oracle is the iterated integers | C.7 share column, C.8 #5, K.6 basis, H.2 `index_matches_fraction_oracle` |
| K1-03 | C.3, C risk 4, E-07, H.2 vs report §4, V, J | Payer funds a `carry_lien` that counts in the payer's budget | R2: payer locks P + C0; the lien is the seller's bond; budget counts C0 only | C.3 lock and capture rows; H.2 `lien_cuts_spendable_not_balance` |
| K1-04 | report §3 `sweep_all` vs report §4, V rule 4 | Checkpoint sweep touches every decaying account | R2 last clause, extended to liens: both are swept only in their own terminal or re-tranche tx. One mid-life touch leaves the hold below P in 9,965 and the lien below D in 10,166 of 20,000 cases | report J2; C.3 sweep row; K.6 "live supply constant"; H.4 act 3 and K.4 compare `{booked, ref}`, not live |
| K1-05 | report §5 vs V.4 vs J.1 | T 96/120 h (C0 178,986) vs 168 h (313,278); settle "+2 d" vs +72 h | Rulings and brief silent: V owns the numbers; 168 h, settle +72 h, release +96 h | report figures; J.1 step 7 |
| K1-06 | both research reports, B.4 `payer` vs J.2, V.5 | Host pays the fee; publisher needs a bond | R4: guest pays; one 410 hold, C0 321,110, D 137,650 at +72 h, outlay exactly 410,000,000 | research Act 2 mappings; B.4 |
| K1-07 | C.3 split row, E-08/09 tests, H.4, K.7(f), L.8 vs report §4, J.2, V.5 | 200,000 posted whole, in a separate tx | R2 + R4: the split is a leg-set of HOLD_SETTLE. Payees get 9,800,000, `commons:fee` 62,350, and 137,650 is waived to the payer; the allocation record sums to 10,000,000 | those tests; C.3; account names |
| K1-08 | C.3, J.2, checklist R-073 vs L.8, S-09 | 60/40 weights live in the BOM; three names for its digest | Spec RGT-008, consistent with R4: 6000/4000 bp in the signed `royalty_policy`, which pins `bom_revision_digest` | C.3, J.2, A, L |
| K1-09 | C.3, V.6, J.3, report, research | Reserve account; flag only; 25/25 split; top-up 16,784; slice of the deposit | R2 + brief R-083: re-tranche the 400 hold at +48 h into 350 open and 50 frozen, top-up 1 u; refund all 50. Sam receives 50,027,969; net cost 350,128,698 | C.3, V.6, J.3 steps 1 and 9 |
| K1-10 | K.6 vs report #4, V.7 | Whole lien forfeited (buyer 10,068.456308) | R2: only D; buyer gets exactly 10,067,330,305, seller keeps 1,126,003 | K.6 asserts; H.4 rt5 |
| K1-11 | E-11, B risk, K.5, report §6, checklist C-9, H.4, N | Adjudicator, disposition or watchtower as authority; fixed 100 vs superlinear; "bond −100 exactly" | R3 for path. Amount per brief: superlinear claim pinned in bond terms; slash = min(claim, live frozen). 100 KNC frozen is 99,999,533 u one epoch later | E-11, B, K.5, H.4 rt4, N Act 4 |
| K1-12 | D.6, M, K.3, V.4 | `window` in the key; book kept in the node; "remaining 5" | R5: the ledger keeps the book per (budget_authority_id, asset), one authority per root mandate; hold decay is a fee | D.6, M, K.3 (a 20 KNC hold leaves 4,984,336) |
| K1-13 | N.3 vs C.1, C.5 | Clock ticks are journal txs; two epochs in one block | CLOCK_ADVANCE is a zero-posting ledger event; each tx records `ledger_epoch` | C.1, C.5, N.3 |

E-06, E-09 and E-10 stand; only their test figures change. SYS-T03/T04 stay covered by `accrue_segment` alone.

### 2. Unified design

**Notation.**
- e is the tx's `ledger_epoch`.
- `touch(a)`: d = booked − booked·I(e)//I(ref); debit a, credit `commons:decay` d, key (a, ref, e); then ref := e.
- C0 = ceil(P·(I(e0) − I(e0+T)) / I(e0+T)); LIEN = ceil(C0·I(e0) / I(e0+T)).
- Every tranche op first touches the hold and the lien. Then H = live hold, D = P + C0 − H, Λ = live lien, k = min(F, D).

**Accounts.**
- Decaying `{booked, ref}`: `spendable`, `hold` and `lien` (per tranche, never swept at checkpoints), `bond_free`, `bond_frozen`.
- Exempt: `commons:decay`, `commons:fee`, `issuer` (= −N).
- Dropped: `carry_lien`, `dispute_reserve`, `payable`, `collector`, `commons_reserve`, `audit_pool`.
- Asset: `knc:fixture:wwaa-poc`, exponent 6.

**op_kinds.** ISSUE_FIXTURE, BOND_POST, BOND_RELEASE, HOLD_OPEN, HOLD_SETTLE, HOLD_RELEASE, HOLD_REFUND_BREACH, HOLD_RETRANCHE, HOLD_DISPOSE, DEMURRAGE_SWEEP, BOND_FREEZE, BOND_SLASH, BOND_UNFREEZE. Zero-posting events: CLOCK_ADVANCE, DECISION_RECORD, POLICY_UPDATE.

| Op | Postings (debit → credit: amount) | Guard |
|---|---|---|
| Issue | issuer → spendable: n | block B0; fixture-issuer signature |
| Post bond | spendable → bond_free: b | bond terms (duty, claim formula, destination, window) signed by the obligor's cold root |
| Open hold | payer spendable → hold: P + C0; seller bond_free → lien: LIEN | dispatch signed after ALLOW; term_cid pins P, T, F, payees, index constants; live funds, free bond and budget suffice |
| Settle | hold → payees: P − F; hold → `commons:fee`: F − k; hold → payer: C0 − D + k; lien → bond_free: Λ | SATISFIED from the pinned authority; e ≤ e0 + T |
| Release | hold → payer: H; lien → bond_free: Λ | release rule matured, no admitted claim; never on timeout alone or UNKNOWN |
| Breach refund | hold → payer: H; lien → payer: D; lien → bond_free: Λ − D | breach decision or seller's signed admission; payer gets exactly P + C0 |
| Re-tranche (slice S) | parent hold → children: P_i + C_i (P − S open, S frozen; C_i and LIEN_i recomputed at e); payer spendable → child: U = Σ(P_i + C_i) − H; parent lien → child liens, difference ↔ bond_free | signed `dispute.provisional_hold` with owner ack; budget room for U |
| Provisional hold | none: FROZEN(case) flag on the S child, set in the re-tranche tx | frozen child accepts only a disposition |
| Disposition (r to payer, c to payee, r + c = S) | hold → payee: c; hold → payer: H − c; lien → payer: floor(D·r/S); lien → bond_free: rest | signed `dispute.disposition` |
| Rights fee split | the payee legs of Settle for fee line G: publisher 70%, pool 28% by policy weights (largest remainder), F = 2%. For 10,000,000: 7,000,000 / 1,680,000 / 1,120,000 / 200,000 | unique utilization_event_id; request digest binds use receipt, `bom_revision_digest`, `royalty_policy_digest`, term_cid; otherwise no legs |
| Sweep | a → `commons:decay`: booked − live | on touch: legs inside the mutating tx, first; at checkpoint: one tx over non-tranche accounts in id order |
| Bond freeze | bond_free → bond_frozen: all | same block carries the validators' decision record on the re-verified predicate |
| Bond slash | s = min(claim, live frozen). bond_frozen → claimant: min(s, restitution); → named destination: the rest of s; → bond_free: remainder | decision in an earlier block; window elapsed, no upheld rebuttal; shortfall recorded, never minted; liens untouched |

### 3. Mandate budget (R5)

available = cap − held − carry − settled − fees.

| Event | held | carry | settled | fees |
|---|---|---|---|---|
| Open | +P | +C0 | | |
| Settle | −P | −C0 | +P − F | +F − k + D |
| Release | −P | −C0 | | +D |
| Breach refund | −P | −C0 | | |
| Dispute opens | | −C0 + ΣC_i | | +D (net change is U) |
| Disposition | −S | −C_S | +c | +D − floor(D·r/S) |
| UNKNOWN, epoch bump, rebind, reissue | no change, no reset | | | |

Checks: Act 1 leaves 199,820,946; Act 2 consumes exactly 410,000,000; Act 3 consumes 350,128,698.

### 4. Invariants after every block

1. Each tx has at least two postings and sums to zero per asset; rows are immutable; replays post nothing.
2. N = −issuer and changes only by ISSUE_FIXTURE; Σ booked + `commons:decay` + `commons:fee` = N.
3. After the checkpoint sweep, every non-tranche decaying account has ref = block epoch.
4. No balance is negative except issuer; commons accounts are never debited.
5. An open tranche is untouched since opening; while e ≤ e0 + T, live hold ≥ P and live lien ≥ booked hold − live hold. Closed tranche accounts are zero.
6. Awards exhaust S. One allocation per utilization event; payee legs + F − k + k = G.
7. Every freeze or slash cites a decision record; slash block is later than freeze block; slashed ≤ live frozen.
8. Per authority, held + carry + settled + fees ≤ cap, and the lines equal a replay of the journal.
9. Sweep keys are unique; the rise in `commons:decay` equals the sum of sweep legs.
10. Sequence contiguous, two distinct enrolled 128s signatures, equal state digests, `ledger_epoch` non-decreasing.

### OPEN QUESTIONS

1. Is T_max one 168 h horizon (V, used here) or the report's 96/120 h? After T_max with no terminal op, does the ledger execute a pinned default, or is a re-tranche mandatory?
2. Slash claim: which inputs feed the superlinear formula (V_c 100, Ω 500, κ 1/4 would give 125 KNC), or is it K's fixed 100 KNC? Where does the amount above restitution go?
3. Act 3: full 50 refund (brief, used here) or J's 25/25 heating credit? Does booking 3 carry the 100 KNC deposit?
4. Genesis funding has no owner. Sam needs at least 1,310.570652 KNC for three bookings (1,210.492332 without that deposit). May credit be issued after B0 so RT5 starts from exactly P + C0?
5. May the exempt accounts carry the brief's names (Human Continuity Endowment for decay, Audit Reserve for the fee), given the spec's default of audit or clearing for the 2%?

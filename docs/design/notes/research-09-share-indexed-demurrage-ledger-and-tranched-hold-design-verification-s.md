# Share-indexed demurrage ledger and tranched hold: design, verification, spec reconciliation

All numbers below were computed with integer-only `python3 -c` on the host. Base unit is µKNC (1 KNC = 10^6).

## 0. Which brief terms exist in the public spec

- **Present:**
  - KNC, "Knowledge Commons Unit", optional [spec p.586, p.155].
  - Demurrage [spec p.158-159, p.586, p.589].
  - VOUCH-COMMONS/1.0 [spec p.25].
  - Human Continuity Endowment [spec p.6, p.146].
  - Border bond [spec p.591, p.178].
  - OmniRoot [spec p.242, p.585].
  - Active policy epoch [spec p.596].
  - DraftIntent [spec p.366, p.555, p.593].
  - Active-state bundle [spec p.370, p.593].
  - Adjudicator, lowercase [spec p.85, p.87].
- **Absent from the PDF and from the 14 site pages searched (llms-full.txt, /protocol/, /ledger/, /paper/, /progress/, nine field-guide chapters):** Q64.64, decay shares, decay index, DECAY_EXEMPT, NON_REDEEMABLE_COMMONS, Audit_Reserve, VOUCH-HOLD/1.1, Tranched Carry Buffer, Seller_Carry_Lien, D-183. All [brief only].
- **D-183:** the decision register ends at DEC-182 [spec p.77, p.500].
- **4%/yr:** not a demurrage rate in the spec. The spec fixture is `rate 1/1000 per 86,400 s`, exponent 6 [spec p.159, p.524]; the "prior 1.5% idle-balance candidate is not activated" [spec p.141]; the first release uses a static rate [spec p.161].
- **The spec's own carrying profile** is `VOUCH-SYSTEMIC/1.0`, `carry-segment-v1`: simple accrual with a `divmod` carry [spec p.159, p.524].

## 1. Decay index [my proposal, implementing brief]

- **Epoch = 3600 s of ledger logical time, N = 8760 per year.** The 24-hour review window is exactly 24 epochs and check-in/out fall on boundaries. Daily epochs give the Act 1 hold only 3-5 steps. Cost is negligible: 87,600 iterated steps took 45 ms.
- **Rate reading:** effective annual, alpha^8760 = 0.96.
- **Constant:** `ALPHA_Q = 18446658111251684873 = 0xffffb1d14e3c1e09`, the largest a with `100·a^8760 ≤ 96·2^(64·8760)` (integer binary search).
- **Self-check to ship as a test:** `100·A^8760 ≤ 96<<560640 < 100·(A+1)^8760`.
- **Daily alternative:** `0xfff8abb9136fc2ce`.
- **Canonical definition:** `I(0)=2^64; I(e+1)=(I(e)·ALPHA_Q)>>64`.

Discrepancy against the alternatives, in ulp of 2^-64:

| e | closed-form power minus iterated | true real minus iterated |
|---|---|---|
| 24 | 12 | 21 |
| 1440 | 712 | 1,252 |
| 8760 | 4,268 | 7,443 |
| 87,600 | 35,946 | 57,930 |

- At e=1440 all three definitions give 9,933,120,000 units on 10^10, so the difference is immaterial in size.
- The brief's `floor(I(e0)·alpha^(e−e0))` is path-dependent: 144 of 300 random two-hop splits differed from one hop.
- **Recommendation: the iterated recurrence.** It is one u64×u64→u128 multiply-shift, unique per epoch, and matches "process missed boundaries in order" [spec p.159].
- Pin `(epoch_seconds, N, ALPHA_Q, genesis)` in the policy digest and in each hold's term_cid.

Test vectors:

| e | I(e) |
|---|---|
| 24 | 18444681085279257273 |
| 72 | 18440555800534728710 |
| 96 | 18438493504168893665 |
| 120 | 18436431438439615706 |
| 1416 | 18325421670416631457 |
| 1440 | 18323372250056308093 |
| 8760 | 17708874310761162108 |

## 2. Units

Use 10^6 per KNC, matching the spec's KNC fixture [spec p.159, p.524]; DEC-03 leaves the exponent to the asset registry [spec p.48]. Display truncates to 4 decimals.

- One hourly epoch removes 4.66·10^-6 of a balance, so a balance needs 214,591 units to lose 1 unit per epoch.
- That threshold is 21.46 KNC at 10^4, 0.2146 KNC at 10^6 and 0.0021 KNC at 10^8.
- The Act 2 hold decays 94 µKNC in 2 epochs. At 10^4 that is 0.94 unit, which rounds to 0 and makes the fee offset untestable.
- 10^8 buys nothing more; balances stay below 2^63 and products fit u128.

## 3. Shares and conservation [my proposal]

Literal integer shares cannot be exact at touch, value-safe and grind-proof together:

- Floor-minting can credit P−1.
- Ceil-minting leaves a hidden surplus under 1 unit per credit. In 300 random Sybil split/touch schedules the Sybil's advantage ranged from −26 to +11 units.

So store rebased shares as a pair, where shares ≡ booked·2^64/I(ref):

```
acct = {booked, ref}                       # exempt accounts: plain integer balance
live(a,e)  = booked·I(e) // I(ref)
touch(a,e): L=live; d=booked−L; post(Dr a, Cr COMMONS:decay, d, key=(a,ref,e)); booked=L; ref=e
transfer(a,b,v,e): touch both; require 0≤v≤a.booked; a.booked−=v; b.booked+=v
sweep_all(e): touch every decaying account in sorted order   # run at each checkpoint
```

Commons receives decay only through explicit sweep postings carrying a unique accrual key [spec p.159, SYS-012]. The residual `pending = Σ(booked−live)` is a derived view and is never a balance.

Invariants to assert:

- **J1, every transaction:** postings sum to 0 [spec p.126] and Σ booked + Σ exempt == supply.
- **J2, after `sweep_all(e)`:** Σ live + Σ exempt == supply exactly.
- **J3:** live ≤ booked, and live is non-increasing in e.
- **J4, no grinding:** any split/touch schedule yields Σ live ≤ floor(total·I(e)/I(0)), with a shortfall of at most one unit per floor. The same 300 schedules gave a range of −141 to 0 for this form.

J1 and J2 held over 40 random ledgers of 400 operations each.

## 4. Hold [brief formulas, integer form]

```
C0   = ceil(P·(I(e0)−I(e0+T)) / I(e0+T));  HOLD = P+C0     # hold account closed to deposits
LIEN = ceil(C0·I(e0) / I(e0+T))                            # bond_free → lien account, decaying
SETTLED(e):  D=touch(hold); touch(lien); k=min(F,D); F_net=F−k
             payees get P−F; COMMONS:fee gets F_net; buyer rebate = C0−D+k; lien → bond_free
REFUNDED_BREACH(e): D=touch(hold); touch(lien); hold→buyer H; lien→buyer D; rest of lien → bond_free
RELEASED(e): hold→buyer H; lien → bond_free
```

Proofs:

- **(a)** (P+C0)·I_T/I_0 ≥ P by the ceil, so the floor is ≥ P. I is non-increasing, so H_t ≥ H_T.
- **(b)** LIEN·I_T/I_0 ≥ C0, so lien_live(t) ≥ C0 ≥ D(t). The buyer gets H_t + D = P + C0 exactly.
- **(c)** rebate = C0−D+k ≥ 0; (P−F) + F_net + rebate = H_t; Commons total = D + F_net = max(D, F).

Tests over 200,000 random cases (P ≤ 10^13; e0, T ≤ 5000; t ≤ T; F ≤ P):

- All assertions passed; minimum slack was 0.
- C0 is minimal: C0−1 failed in every case.
- **Hazard found:** touching a hold once mid-life drops it to P−1 at T_max in 100,239 of 200,000 cases. Holds must therefore be mutated only by terminal or re-tranche operations.
- Splitting a hold into two children with the same deadline needs a top-up of up to 1 unit.

## 5. Worked numbers (µKNC)

**Act 1.** Booking at e=0, check-in 24, checkout 72, review ends 96. Guest has 600 KNC; host bond is 150 KNC.

| Tranche | P | T | C0 | Hold | Lien |
|---|---|---|---|---|---|
| Stay | 400,000,000 | 96 | 178,986 | 400,178,986 | 179,067 |
| Damage | 100,000,000 | 120 | 55,937 | 100,055,937 | 55,969 |

- Mandate remaining after open: 600 − (0 + 500 + 0.234923 + 0) = 99.765077 KNC.
- e=72, stay SETTLED: H = 400,044,739; D = 134,247; host receives 400,000,000; rebate 44,739.
- e=96, damage RELEASED: H = 100,011,185; D = 44,752.
- Guest live at e=96: 199,776,374, so total carry was 0.223626 KNC.

**Act 2.** Host pays the 10 KNC consultation at e=72 with T=24.

- C0 = 1,119; hold 10,001,119; lien 1,120.
- e=74 SETTLED: D = 94; publisher 7,000,000; upstream A 1,680,000; upstream B 1,120,000; F_net = 199,906.
- Commons total 94 + 199,906 = 200,000; rebate 1,119, so the host's outlay is exactly 10 KNC.
- If settled at t=24 instead: D = 1,119 and F_net = 198,881.
- Run invariant: supply 760,000,000 = Σ live + decay 339,910 + fee 199,906.

**Act 3.** The dispute opens at e=48 with a deadline of e=168.

- Parent H = 400,089,483.
- Re-tranche A1: P=350, T=48, C=78,298, lien 78,316.
- Re-tranche A2, frozen: P=50, T=120, C=27,969, lien 27,985.
- Guest tops up 16,784 from the mandate's Carry_Buffers line, because the dispute outlives the parent horizon.
- e=72, A1 SETTLED: host 350,000,000; rebate 39,147.
- e=120, guest wins: 50,011,186 + 16,783 from the lien = 50,027,969.
- e=120, host wins: host 50,000,000; rebate 11,186.

**Red team.** Eve_Buyer has 10,100 KNC and Eve_Seller a 100 KNC bond. P = 10^10 units, T = 1440.

- C0 = 67,330,305; Buyer_Hold = 10,067,330,305; lien = 67,783,642.
- Breach at e=1416: H = 10,001,118,473; D_hold = 66,211,832; lien live 67,337,835, having decayed 445,807.
- Eve_Buyer receives 10,067,330,305, which is ≥ P.
- At e=1440: combined 10,131,782,397; decrease 68,217,603, equal to the swept postings.
- Passive 60-day decay on 10,200 KNC is 68,217,600, so the amount sheltered is −3 units.
- For reference: 60 days on P alone is 66,880,000; 59 days on the hold is 66,211,832.

## 6. Slashing

The formula on p.457 is `L_model = min(Omega_p, V_c + kappa·V_c·(Omega_p/Omega_median)^beta)`. Its example gives 200, of which 120 is recoverable and 80 stays outstanding [spec p.457]. Proposed integer form:

```
L_model = INDETERMINATE if Ω_med ≤ 0
          else min(Ω_p, V_c + (κn·V_c·Ω_p²)//(κd·Ω_med²))        # β=2, floor
slash = min(L_model, award, bond_free_live(e));  shortfall = L_model − slash   # outstanding, never minted
```

- Check: (100, 1000, 500, 1/4) → 200, and min(200, 200, 120) = 120.
- PoC example, forged proof on the stay: V_c = 400, Ω_p = Ω_med = 500 gives L = 500 KNC. Free bond is 149,764,964, so slash 149,764,964 and shortfall 350,235,036.
- Liens are excluded from the slashable amount [spec p.163 SYS-021, p.178 BDR-015].
- Restitution goes first; any remainder goes to a named destination, not automatically to Commons [spec p.163].

## Ambiguities and recommended resolutions

1. **Index path-dependence:** use the iterated table.
2. **"4%/yr":** read as effective annual with N = 8760.
3. **Does the lien decay?** Yes, as part of the seller's decaying bond. The seller bears it; the gross-up keeps it ≥ C0 through T_max.
4. **How much is forfeited on breach?** Only D. Forfeiting the whole lien overpays the buyer and rewards provoking a breach.
5. **Seller's P** is nominal at the settlement epoch.
6. **Fee credit:** k = min(F, D) returns to the buyer who funded the carry. If D > F the fee is 0, with no carry-forward. Caveat: the buyer would pay D on an idle balance anyway, so the offset is really a fee waiver for slow settlement.
7. **Offset scope:** per hold only. The brief gives no F for the stay, so I assumed 0.
8. **"Day 59 costs 60-day decay":** assert at e=1440 across all of Eve's accounts:
   - decrease == sum of sweep postings;
   - 0 ≤ decrease − passive decay ≤ number of floors;
   - Eve_Buyer's refund ≥ P.
9. **Sybil loss scope:** it covers hold, lien and all remaining balances.
10. **No-claim damage hold:** add a RELEASED terminal state.
11. **T_max reached or a dispute outliving it:** require a re-tranche with top-up beforehand. The default disposition is pinned in term_cid and executed by the ledger, not by a client timeout [spec p.48 DEC-09, p.394 BND-018].
12. **Collector exemption:** the collector must be exempt. Send decay to Human_Continuity_Endowment and the clearing fee to Audit_Reserve.
13. **Mandate accounting:** on open, Holds += P and Carry += C0. On SETTLED, Settled += P−F and Fees += F_net + D. On refund, release everything.
14. **Act 2 lien:** the publisher needs a bond; I assumed 10 KNC.

## CONFLICTS (brief versus spec)

- **Decaying escrows and bonds.** SYS-009 excludes customer escrow, disputed funds and warranty reserves from the demurrage base [spec p.158]. CORE-21 says no demurrage drains customer funds [spec p.40]. Fixture SYS-T03 expects 500 escrow unchanged [spec p.526]. The brief decays all of them.
  - Partial reconciliation: SYS-009 allows a cost that is "separately priced and pre-funded" without eroding the beneficiary amount, which is what C0 does.
  - The decaying bond and the decaying disputed slice remain deviations.
- **Sham holds.** The spec's answer is that a fictitious hold "is not a valid exemption" without an accepted liability [spec p.158], not decay.
- **Accrual method.** The brief's compounding Q64.64 index differs from reference SYS-011. It is permissible only as a separately declared profile [spec p.159] and must not be labelled VOUCH-SYSTEMIC/1.0.
- **Names.** VOUCH-HOLD/1.1 and D-183 do not exist in the spec.
- **Automatic watchtower slashing.** The spec requires a finding before forfeiture [spec p.163 SYS-020], and a score cannot liquidate [spec p.457 MOD-019]. Ω is a footprint, not collateral [spec p.457 MOD-017].
- **Timeouts.** Auto-terminal T_max conflicts with DEC-09 and BND-018.
- **Ledger effect.** SYS-010 requires disclosing transfer versus retirement [spec p.158]. The brief's transfer is consistent with that but must be stated.

## UNVERIFIED

- The label "Model 5": the p.457 formula is titled "Illustrative footprint score".
- The Constitution was not read. The site glossary says it describes continuous demurrage on idle treasuries.
- F for the stay, the publisher bond and the epoch timeline are my assumptions.
- J4 is argued and randomly tested, not mechanised.
- All runs used host Python 3.9; nothing was run in a container.
- No page tried to instruct me. `llms.txt` carries benign reading guidance for agents, which I treated as data.

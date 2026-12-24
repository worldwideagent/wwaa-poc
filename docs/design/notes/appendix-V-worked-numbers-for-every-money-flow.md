# Appendix V - Worked numbers for every money flow

> **Note on amounts (23 December 2026).** This planning note calculates the damage hold up to its time limit only. Since this date the damage hold is also funded through its 24-hour claim window (ruling 20), so its carry and lien, and every total that contains them, are slightly higher. `tests/fixtures/contract/golden_numbers.json` holds the current figures.

Base unit u = 10^-6 KNC; figures are `units (KNC)`. All values come from exact Python integer arithmetic, with no floats.

**Verified:**
- Every figure is identical for any lock epoch e0 in [0, 6000) hours, and under both candidate epoch lengths.
- The hold and lien properties held in 20,000 random (P, e0, T) cases.
- Spec pp. 127, 158, 159, 163, 378 and 526 were read.

**Not verified:** the brief's own "Decision #183 / VOUCH-HOLD/1.1" text (only the task digest was available), and nothing was run against a ledger.

## V.1 Index constants

| | Hour epochs (N = 8760) — recommended | Day epochs (N = 365) |
|---|---|---|
| alpha_q | 18446658111251684873 | 18444681085279257294 |
| Decay per epoch | 4.660 ppm | 111.835 ppm |
| I(N) | 17708874310761162108 | 17708874310761169335 |
| Below floor(0.96·2^64) | 7,443 ulp | 216 ulp |

- **Derivation:** alpha_q is the largest integer a with `100·a^N <= 96·2^(64N)`, found by binary search on Python ints. Commit the constant plus a test asserting that inequality and its failure for a+1. [poc]
- **Recurrence:** the iterated form `I(e+1) = I(e)·alpha_q // 2^64` is normative. The brief's closed form `floor(I(e0)·alpha^(e-e0))` differs in the low bits, so validators would disagree. [poc]
- **Hourly test vectors:** I(168) = 18432307998787561114; I(1440) = 18323372250056308093.
- **Why hour:** the 24-hour release window, checkout time and UNKNOWN retry need sub-day resolution on the one logical clock. The 60-day drill costs 1,440 index steps.

## V.2 Rounding rules [poc]

1. Live value uses one division from the anchor: `live = V·I(e) // I(e_anchor)` (floor).
2. `decay = V - live`. Never round the two sides independently.
3. `C_0 = ceil(P·(I0 - IT)/IT)` and `lien = ceil(C_0·I0/IT)`.
4. A hold is re-anchored only by a payout, never by a read or a sweep.
5. Royalty split uses integer largest-remainder with ties by fixed beneficiary order. Example: 10,000,001 gives 7,000,001 / 2,800,000 / 200,000.
6. `net_fee = max(0, fee - D)` is plain integer subtraction.

## V.3 Checks on the brief's formulas

| Brief claim | Result | Smallest fix |
|---|---|---|
| Lock P + C_0 keeps live value at least P through T_max | True only under rule 1, with zero slack: H(T_max) = P exactly, and C_0 is minimal | Keep rule 1; add a property test |
| Balances are "integer decay shares" | Literal shares (floor on mint, floor on read) end at P - 1 in 9,770 of 20,000 cases, e.g. 400 KNC, T = 168, e0 = 1 | Store (principal, anchor epoch), not shares; or add 1 guard unit to C_0 |
| Sweep "when touched" | Sweeping every epoch leaves the 400 KNC hold 97 u short at 168 h and the 10,000 KNC hold 718 u short at 60 days | Rule 4 |
| Lien formula | Correct and exactly minimal at T_max; never short in the random cases | Bond live value at e0 must be at least the sum of liens |
| Rounding breaks conservation | Never: decay is a difference and every sweep is a balanced posting. What breaks is hold solvency by 1 u (rows 2-3) | Rule 2 |
| Buyer recovers principal "through the lien" | The buyer gets at least P even without the lien; the lien restores C_0 | Reword |

## V.4 Act 1

T_max = 168 h for both holds [poc]: 24 h lead, 48 h stay, 24 h damage window, 72 h slack. Both lock at e0. No clearing fee in Act 1 [poc].

| | Stay hold | Damage hold |
|---|---|---|
| P | 400,000,000 (400.000000) | 100,000,000 (100.000000) |
| C_0 | 313,278 (0.313278) | 78,320 (0.078320) |
| Buyer lock | 400,313,278 (400.313278) | 100,078,320 (100.078320) |
| Seller lien | 313,524 (0.313524) | 78,382 (0.078382) |
| Terminal event | SETTLED at +72 h | RELEASED at +96 h |
| Decay swept to collector | 134,292 (0.134292) | 44,762 (0.044762) |
| Seller receives | 400,000,000 | 0 |
| Buyer receives | rebate 178,986 (0.178986) | 100,033,558 (100.033558) |

- **Mandate:** total locked is 500,391,598 (500.391598), so the 600 KNC cap covers it with 99,608,402 (99.608402) to spare.
- **Bond:** liens total 391,906 (0.391906) against the 150 KNC bond, which covers them.
- **Sam's net cost:** 400,179,054 (400.179054).
- **Budget after Act 1:** 199,820,946 (199.820946) remains if swept decay counts as fees [poc].
- **Booking 2 does not fit:** it needs 410,321,110, so the same mandate cannot fund it. Smallest fix: one cold-root mandate per booking, with `fee_limits` of at least 10 KNC for Act 2 [spec p.555].

## V.5 Act 2 settlement

One hold with P = 410 KNC (stay plus rights fee) [poc], T_max = 168 h, C_0 = 321,110 (0.321110), lien 321,362 (0.321362). It settles at +72 h in one transaction.

| Account | Posting (u) | KNC |
|---|---|---|
| hold:b2 | -410,321,110 | -410.321110 |
| commons:collector (decay) | +137,650 | 0.137650 |
| alex | +400,000,000 | 400.000000 |
| maya (70%) | +7,000,000 | 7.000000 |
| acoustic_lab (60% of the 28% pool) | +1,680,000 | 1.680000 |
| hvac_coop (40% of the pool) | +1,120,000 | 1.120000 |
| commons:reserve (200,000 - 137,650) | +62,350 | 0.062350 |
| sam (rebate, the whole C_0) | +321,110 | 0.321110 |
| **Sum** | **0** | |

- Sam's all-in cost is exactly 410.000000 KNC.
- Boundary test: at +104 h decay is 198,812 and the net fee is 1,188. At +105 h decay is 200,723, the net fee is 0 and the rebate falls to 320,387.

## V.6 Act 3

Lock 400,313,278 with T_max = 168 h. The disputed slice keeps decaying, per the brief's "only commons accounts are exempt".

| Time | Event | Postings |
|---|---|---|
| +48 h | Dispute opens, bundle exported | None. The hold is flagged frozen = 50,000,000; its live value is 400,223,745 |
| +72 h | Checkout by nomad | collector +134,292; alex +350,000,000; hold keeps 50,178,986, re-anchored |
| +80 h | Resolution: refund | collector +1,871; sam +50,177,115 (50,000,000 refund plus 177,115 carry) |

- The three postings sum to 400,313,278. Sam's net cost is 350,136,163 (350.136163).
- If the dispute resolves for Alex instead: alex +50,000,000 and sam +177,115.
- Variant with the 350 released at dispute open (+48 h): sweeps are 89,533 then 7,489, Sam receives 50,216,256, and his net cost is 350,097,022.

## V.7 Red team 5

P = 10,000 KNC, T_max = 1,440 h, breach at +1,416 h (day 59).

| Item | units (KNC) |
|---|---|
| C_0 | 67,330,305 (67.330305) |
| Buyer lock | 10,067,330,305 (10,067.330305) |
| Lien, which is the minimum bond live at e0 | 67,783,642 (67.783642) |
| Hold live value on day 59 | 10,001,118,473 (10,001.118473) |
| Hold decay swept to collector | 66,211,832 (66.211832) |
| Lien forfeited to buyer | 66,211,832 (66.211832) |
| Lien's own decay to collector | 445,807 (0.445807) |
| Lien remainder back to seller | 1,126,003 (1.126003) |
| Buyer recovers | 10,067,330,305, which is 100% of the lock and 100.673% of P |
| Combined loss, equal to the commons gain | 66,657,639 (66.657639) |

- Holding the same two amounts liquid for 59 days loses the identical 66,657,639, so the sham shelters nothing.
- Red-team cases 1, 2, 3 and 6 produce zero postings.
- Red-team 4: the slash is capped by the live bond minus open liens; a 150 KNC bond is worth 149,932,910 at +96 h.

## OPEN RISKS

- **Spec conflict:** SYS-009 excludes customer escrow and disputed funds from the demurrage base, and SYS-011 is simple accrual with a carried remainder rather than a compounding index [spec pp.158-159]. Under the spec every C_0, lien and rebate above is zero, so this must be labelled a brief-only extension. Suggest also shipping SYS-011 as a separate pure function with SYS-T03/T04; I confirmed T04 gives 500,000 + 449,750 and closes at 899,050,250.
- **Zero slack at T_max:** any extra floor breaks settlement by 1 u. After T_max the live value drops below P, so an auto-terminate rule is needed, plus a rule for disputes that outlast T_max (the Act 3 slice has 156,542 u of slack there).
- **Mandate cap:** 600 KNC funds one booking only. Per-booking mandates, and whether decay consumes budget, are plan decisions.
- **Fee offset:** modelled as a reduced reserve fee refunded to the buyer. The spec's 2% is audit or clearing, not a commons reserve [spec p.127], and one collected unit must not count as both charge and rebate [spec p.158]. Keep it a single posting.
- **Act 3 and slash choices are [poc]:** the timing of the 350 release, and the slash amount and destination. Compensation does not automatically go to the commons reserve [spec p.163].

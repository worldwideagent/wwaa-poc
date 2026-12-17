# VOUCH, money, royalties, demurrage, bonds: spec findings for wwaa-poc

No source text tried to instruct me. Page tags are PDF pages of the v5.3 spec.

## 1. Brief terms versus the spec

| Term | Status |
|---|---|
| KNC | Present. "Knowledge Commons Unit", a working name, optional, unissued [spec p.25, 586]. Used only illustratively (e.g. `"asset_id": "knc:fixture:claim", "exponent": 6` [spec p.524]). The Constitution expands it as "Kinetic Network Credit" [site /field-guide/money-and-clearing/]. |
| D-183 / Decision #183 / DEC-183 | Absent. Decisions are DEC-01–182 [spec p.14, 54, 77]; [site /ledger/] agrees (DEC-157 to 182). |
| VOUCH-HOLD/1.1 | Absent, zero hits. |
| Share-indexed demurrage, decay index, Q64.64, fixed-point, carry buffer, tranched holds | Absent, zero hits in spec and site. [brief only] |
| Watchtower, 2-of-3 validators, self-escrow | Absent. |
| OmniRoot | Present, but it is a digest committing to permitted compartments inside a publisher `spine.checkpoint` [spec p.464, 585], not a Merkle root over ledger events. |
| ActivePolicyEpoch | Present as "Active policy epoch" [spec p.596]; active policy root [spec p.447]. |
| Border bond | Present: finite pledged collateral tied to actual duties; it does not itself authorize seizure [spec p.591]. |
| VouchBond | Present: a label for a scoped, funded warranty; not a new asset [spec p.391, 594]. |
| DraftIntent, Active-state bundle, adjudicator | Present [spec p.366, 593; p.370, 593; p.85, 87]. |

Named profiles:
- `VOUCH-2.0` [spec p.34]
- `VOUCH-CLEAR/1.0` [spec p.129]
- `VOUCH-COMMONS/1.0` [spec p.25]
- `VOUCH-CONTINUITY/1.0` [spec p.146]
- `VOUCH-SYSTEMIC/1.0`, subprofile `carry-segment-v1` [spec p.155, 524]
- `VOUCH-MULTI`, unversioned [spec p.240]
- Charter `WWAA-ECONOMICS/1.1` [spec p.4]
- Strings: `sql-clearing-v1` [spec p.461], `vouch-clear-reference-0.1` [spec p.490], `vouch-commons-research-v0` [spec p.479]

## 2. VOUCH object model and state machine

**Ledger core** [spec p.126, 465]
- `account(tenant,id,asset,kind)`
- `journal_tx(tenant,id,principal,op_kind,idem_key,request_digest,reversal_of,committed_at)` with `UNIQUE(tenant,principal,op_kind,idem_key)`
- `posting(tenant,tx,ordinal,account_id,asset,units numeric(38,0) <> 0)`
- `outbox`
- Production also needs holds, a consumption journal, an inbox, payout liabilities, reconciliation and adjustments.

**Invariants** [spec p.126]
- At least two postings per transaction and `SUM(signed_units)=0` per asset.
- Lock hold and budget rows in deterministic order and test the spendable balance.
- One logical effect per tenant/principal/operation key plus request digest.
- Posted rows are immutable; adjustments are linked new transactions.
- The outbox is written in the same transaction.
- CORE-07: postings balance per asset. CORE-08: a tariff names all beneficiaries [spec p.38].
- INV-POOL-CONSERVATION (CORE-07, 08, 20, 21): postings conserve each funded allocation per asset and preserve exclusive holds; no event, edge or score invents a pool [spec p.458].
- INV-ORIGINAL-OPERATION: retries and UNKNOWN keep their original identity and encumbrances [spec p.458].

**Money type**: `{"asset_id","exponent","amount"}`, amount an integer string [spec p.128, 274]. Distinct assets are never summed [spec p.126].

**Driver** [spec p.125, 469]: `capabilities()`, `authorize()/reserve()`, `capture()/book()`, `status()/reconcile()`, `refund()/adjust()`, `verify_evidence()`. Observation is `ACCEPTED / PENDING / REJECTED / UNKNOWN`.

**Lifecycle**
- Offer, earned use, funding reservation, allocation, capture, settlement, payout, adjustment [spec p.124].
- Master states: Reserved; capture/settlement/payout pending; unknown; settled; adjusted [spec p.47].
- Commerce payment: `RESERVED / AUTHORIZED → CAPTURE_PENDING → CAPTURED`, with explicit UNKNOWN [spec p.275].
- Refund: `REFUND_AUTHORIZED → PENDING → CONFIRMED` (plus UNKNOWN), each bound to a funded source [spec p.275].
- Claim value moves through disjoint states: suspense, claim-reserved/disputed, beneficiary-payable, payout-in-flight [spec p.467].

**UNKNOWN**
- After an uncertain call, set `PAYMENT_UNKNOWN` and reconcile the original operation key [spec p.124].
- Holds are not released because a lease or quote expired (BDR-011) [spec p.177].
- UNKNOWN holds still consume mandate budget. CLI-007 example: budget 10, booked 3, held 5, so 2 remains [spec p.367].

**Receipt**: `vouch.receipt` binds receipt_id, revision, issuer, caller, publisher, exchange_id, intent_id, accepted_contract (quote and acceptance digests), request and answer digests, grant, license_digest, royalty_policy_digest, utilization_event_id and digest, allocation_digest, rail_profile, asset/exponent/amount, `status` (e.g. "BOOKED") and `finality_basis` [spec p.125, 463]. No record hashes its own future receipt [spec p.524].

**Hospitality**: check-in/out, completion, deposit release and damage findings have separate states and contest windows [spec p.279]. Holdback and release conditions are fixed in advance [spec p.275].

**Disputes**: `PROVISIONAL_HOLD` is scoped and reviewable (DSP-005/006) [spec p.378]. Example: of a 1,000 payable, 600 is held and 400 flows normally; the disposition of 250 + 50 + 300 exactly exhausts the 600 [spec p.380].

**VOUCH-CLEAR**: OFFERED → PREPARED → DECIDED (COMMIT/ABORT) → APPLIED, plus IN_DOUBT; never infer ABORT from elapsed time [spec p.133]. Out of PoC scope [my proposal].

**Rail-agnostic** means one accounting contract over five rail profiles, each keeping its own finality and reversal risk [spec p.123]. The PoC is the "SQL quota / mutual credit" rail: committed balanced posting, with credits not automatically cash [spec p.123].

### Posting rules for the PoC [my proposal, built on the pages above]

- **Account kinds**: `spendable`, `hold:stay`, `hold:damage`, `dispute:reserved`, `payable:<beneficiary>`, `suspense:provenance`, `pool:audit`, `bond:<obligor>`, `collector:carrying`. Use one asset at exponent 6.
- **Act 1**: reserve 400 and 100 as two separate holds (guest spendable to hold). Capture 400 to the host payable on the accepted completion predicate. Release the 100 only after the contest window.
- **Act 2**: the host pays the 10-unit oracle fee from its own entitlement, mirroring a publisher funding a child job from its 70% [spec p.268]. G = 10,000,000 units splits 7,000,000 / 2,800,000 / 200,000; the pool splits 1,680,000 / 1,120,000 (checked with integer arithmetic). The 60/40 pool split matches the spec's own worked example [spec p.127].
- **Act 3**: place a PROVISIONAL_HOLD on 50 of the damage hold; the undisputed 50 follows its own release. The bundle carries operation, hold and case IDs [spec p.593]. The rival client must not reset idempotency or budgets [spec p.370, 367].
- **Order of operations**: claim the operation key, lock, write the allocation digest before capture [spec p.124, 343], post balanced, write the outbox, issue the receipt.

## 3. The 70/28/2 split

- **Definition**: a proposed template for a knowledge consultation. Agreed G splits 70% publisher, one total 28% upstream pool, 2% audit [spec p.127]; elsewhere the 2% is "audit/clearing" [spec p.143].
- **Not universal**: it is one accepted example, not a universal fee [spec p.454]. It does not automatically apply to a goods or service price [spec p.78], and is never an automatic charge on a person [spec p.143].
- **The 2% is not a Commons reserve by default.** The Commons variant redirects it only through a new accepted tariff [spec p.143]: "Commons 70/28/1/1" [spec p.135], `knowledge-commons-70-28-1-1` [spec p.479], i.e. reserve 1 plus buyback 1 [spec p.268]. Constraint: `audit + operations + reserve_inflow + buyback_budget <= protocol` [spec p.143]. No fee is spent twice [spec p.135].
- **Non-cascading**: each upstream node receiving F retains rF and forwards (1-r)F by child weights summing to one; never restart 28% against G at each hop [spec p.127, 108].
- **Worked example**, 15,000 micro-USD: publisher 10,500; A receives 2,520 and keeps 1,890; C 630; B 1,680; audit 300 [spec p.127].
- **Real funded use only**: a new royalty needs `utilization_event_id`/digest, accepted terms and a finite funded pool; time, citation or training labels create nothing (CORE-20, SYS-002, SYS-006) [spec p.40, 155, 156]. Gate: `sum(beneficiary_amounts) + explicit_remainder == pool` [spec p.156].
- **DAG model**: `W[i,j] >= 0; sum_i W[i,j] <= 1; alpha[j] = 1 - sum_i W[i,j]; q = r + W q; p = diag(alpha) q` [spec p.454]. Example: 100 into C gives C 60, B 24, A 16. MOD-005 to 008: an ancestry edge alone creates no entitlement; reject cycles; production uses deterministic topological integer allocation with conserved suspense, not floating-point inversion [spec p.454].
- **Rounding**: deterministic integer largest-remainder with stable ties [spec p.127]. `F = rounded 0.02G`; if P is supplied, F is about P/49 [spec p.135].
- **Unresolved beneficiary**: route to named funded suspense, e.g. 2,520 known and 1,680 suspense [spec p.332].
- **Bogus claims and bounties**: a 40% bounty comes out of a real recoverable bond; 70/28/2 applies only to the remainder (10,000 gives 4,000, then 4,200 / 1,680 / 120) [spec p.221]. Watermarks do not establish prohibited training [spec p.221].

## 4. Units and token language

- The spec has no native unit of account. It uses explicit asset IDs such as `fiat:USD` and `quota:rd:credit` (exponent 3) [spec p.461].
- No token is required [spec p.123]. Core VOUCH needs no native asset [spec p.128]. P0/P1 needs no custom consensus chain [spec p.71]. The first pilot should use ordinary money [spec p.337].
- KNC-Internal units may be nonredeemable credits and are not the external instrument [spec p.591]. Ticker equality does not identify an asset [spec p.479].
- The site states there is no token and no presale [site /progress/].
- [my proposal] Name the asset `quota:openstay-poc:credit` or `knc:fixture:poc`, displayed as "KNC (fixture credit, nonredeemable)". Avoid token, coin, mint, burn, stake, yield, price and sale.

## 5. Demurrage and carrying charges

- **Anti-rent law** [spec p.4]: opted-in asset, publication and custody profiles price their resource with bounded, prospective terms. Boundary: private memory, another beneficiary's payable and refundable bonds are "not an unpledged treasury available for demurrage".
- **CORE-21**: a charge names authority, asset, base, rate, interval, cap and destination; no demurrage drains customer funds, warranty pledges or circularity escrow [spec p.40].
- **SYS-003**: no silent attachment to every stored fact or wallet [spec p.155].
- **Four distinct charges**: currency demurrage (eligible spendable balances only), publication/maintenance fee, custodial/location charge, risk collateral. The bond is "not earned revenue or an idle hoard" [spec p.158].
- **SYS-009 exclusions**: beneficiary payables, customer escrow, disputed funds, warranty/circularity reserves, restricted grant capital, HCE and care funds. A fictitious hold is no exemption: an encumbrance needs an accepted liability, scope and release rules [spec p.158].
- **SYS-010**: a holder-to-collector transfer leaves claims N unchanged and creates no reserve R [spec p.158].
- **SYS-011 reference accrual** [spec p.159]:
  - `den = rate_denominator * period_seconds`
  - `numerator = B * rate_numerator * elapsed_seconds + carry`
  - `fee_units, carry_next = divmod(numerator, den)`
  - Accrue before any balance mutation; post the fee and cursor atomically.
- **SYS-012**: unique accrual key; holder debit and named collector credit posted once [spec p.159].
- **Fixtures**:
  - SYS-T03: 1,000 eligible plus 500 escrow at 0.1% gives fee 1, eligible 999, escrow 500, collector 1 [spec p.526].
  - SYS-T04: B = 1,000,000,000, rate 1/1,000 per 86,400 s; accrue at 43,200 s (fee 500,000), transfer 100, second fee 449,750, close 899,050,250 [spec p.159, 526]; reproduced with integer arithmetic.
  - Record fields: `carry-segment-v1` with `eligible_units, fee_units, rate_numerator, rate_denominator, period_seconds, carry_in, carry_out, collector_account_id, balance_version, prior_cursor_digest` [spec p.524].
- **Model 4**: `db/dt = -lambda*b + eta*i(t)` is an illustration, "not a money-minting or posting rule". MOD-013/014: use the discrete rule; pledged cover, customer escrow and care reserves are not idle budget [spec p.456].
- **Decisions**: DEC-44 scoped and prospective [spec p.53]; DEC-65 [spec p.55]; DEC-74 [spec p.56]; DEC-119 a canary cannot levy a charge [spec p.63]; DEC-155 [spec p.70]; DEC-179 [spec p.77].
- **Status**: the 1.5% idle-balance candidate is not activated [spec p.141]. The first release uses a static adopted rate [spec p.161, 165].
- **Related**: BND-016 "decay" lowers only new-offer cover limits and is not demurrage [spec p.394]. Carrying charges cannot consume funded suspense [spec p.332].

## 6. Bonds, slashing, liability

- **SYS-004**: a larger bond does not make evidence true [spec p.155].
- **SYS-018 reserve example**: `rate = min(r_cap, r_base + alpha*c*c)`; `required_reserve = ceil_to_asset_unit(E * rate)`. E = 1,000,000 at c = 0.60 gives 112,000 [spec p.162].
- **SYS-020 to 022**: finding before forfeiture (duty, evidence, causal finding, authority, appeal); finite recovery. A 12,000 bond with 2,000 encumbered recovers at most 10,000 of a 15,000 award [spec p.163, 526]. Proof of contradictory signing establishes that predicate only, not downstream damage [spec p.163].
- **Model 5**: `L_model = min(Omega_p, V_c + kappa*V_c*(Omega_p/Omega_median)^beta)`, beta > 1, reference beta = 2. Example 200; recover at most allocated cover of 120, with 80 outstanding. MOD-019: a score cannot liquidate a treasury [spec p.457]. DEC-181 [spec p.77].
- **VouchBond BND-001 to 020** [spec p.391-394]: several versus pooled liability (8 × 625; two liable gives 1,250); pool 5,000 less 3,000 reserved leaves 2,000 available; no double pledge (BND-008); unknown effects are not freed by timeout (BND-018).
- **Equivocation predicate**: `checkpoint_key = (issuer, log_namespace, branch_id, sequence)`; conflict means two authorized final statements with the same key and different roots [spec p.104]. Conflict evidence fields are listed [spec p.464].
- **No automatic seizure**: not for timeout, canary failure or honest reversal [spec p.359]. DSP-017/018: a bond cannot be debited twice [spec p.380]. Awards of 400 against a 300 bond leave 100 unpaid [spec p.376]. DEC-81, DEC-114, DEC-118 [spec p.57, 63].
- **Records**: `reserve` and `disposition` [spec p.524]; Bond/VOUCH fields [spec p.521].

## 7. Commons pots

- **Compartments**: service payables/security; restricted grants/HCE; operating/endowment capital; KNC backing R against unit claims N [spec p.138].
- **HCE (`VOUCH-CONTINUITY/1.0`)**: corpus, investment return, spendable program funds, service authorizations/holds, earned provider payables, support status. HCE-004 keeps HCE, R, payables and security funds disjoint [spec p.146, 147].
- **Slashing proceeds** are not recurring funding (HCE-008) [spec p.148] and never automatically become Commons reserve [spec p.163].
- **"Audit reserve"** is absent as a term; the spec has an audit pool or budget [spec p.127, 268].
- **Nonredeemable**: only planning points [spec p.169] and KNC-Internal credits [spec p.591] are so described.

## CONFLICTS (brief versus spec)

1. D-183 / Decision #183 does not exist; do not cite it.
2. VOUCH-HOLD/1.1 does not exist; cite VOUCH-2.0 plus COM/DSP/BDR hold rules.
3. Q64.64 share-indexed decay conflicts with SYS-011/012: the spec wants exact integer divmod, a per-account cursor and a balanced posting to a named collector. An index that shrinks balances posts nothing.
4. Decaying escrows, holds and Border bonds contradicts p.4, CORE-21, SYS-009, MOD-014 and fixture SYS-T03. "Carry" in the spec is a division remainder, not a buffer on holds.
5. The spec's defence against sham self-escrow is rejecting an encumbrance that lacks an accepted liability, scope and release rules, not decaying holds.
6. The 2% goes to audit by default. "Commons reserve" requires the separately accepted 70/28/1/1 tariff.
7. 70/28/2 is a knowledge template. The oracle fee may adopt it only as an accepted tariff bound to a utilization event; it never applies to the 400 stay.
8. Watchtower auto-slashing conflicts with SYS-020, BND-005, DSP-017 and p.359. It needs a decision record, authority and appeal state, and is capped at pledged cover.
9. A hash-chained validator ledger with OmniRoot as an event Merkle root is not the spec's reference (ordinary SQL ledger [spec p.155]; no custom chain [spec p.71]). Frame it as an "internal quorum" verifier profile [spec p.241] and rename the root.
10. KNC as the settlement unit: the spec treats KNC as optional and unissued. Use a fixture credit.
11. Superlinear liability is a bounded model output, not a collectible amount.
12. Unlicensed-training detection cannot auto-create liability, and consumer misuse is not "equivocation" [spec p.221].

## UNVERIFIED

- The 12-page Constitution was not read directly, only through field-guide paraphrase. It may be the origin of "Kinetic Network Credit", continuous demurrage and super-linear collateral.
- Figures 11-13 (payment state diagram, royalty figure) are not text-extractable.
- Appendices M (CLEAR vectors), O.4 (COM-014-017 stay fixtures) and AW (MOD-T fixtures), and p.490, were not read in full.
- VOUCH-MULTI's version number, and any default hold TTL or contest-window length, were not found.
- The Markdown mirror embedded in the PDF was not examined.

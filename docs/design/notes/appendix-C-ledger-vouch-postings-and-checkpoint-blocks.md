## Appendix C - Ledger, VOUCH postings and checkpoint blocks

Label everywhere: an internal-quorum checkpoint log over an ordinary SQL ledger; issuer finality, not a WWAA chain [spec p.155, p.241, p.464].

**C.1 Journal** (one SQLite replica per sequencer and validator; four-table core [spec p.465])

| Table | Rules |
|---|---|
| `account(id, asset, kind, owner, scope_ref)` | PK (id, asset) |
| `journal_tx(id, principal, op_kind, idem_key, request_digest, reversal_of, decision_ref, block_seq)` | UNIQUE (principal, op_kind, idem_key): same digest replays, changed body is 409 [spec p.126] |
| `posting(tx, ordinal, account_id, asset, units)` | signed integer micro-units, credit positive |
| `tx_seal(tx)` | [poc] insert trigger aborts unless 2+ postings and per-asset sum is zero; sealed txs take no postings |
| `outbox(event_id, tx, event_type, payload, published_at)` | same transaction; only `published_at` mutable |

Projections [poc]: `hold`, `dispute_case`, `bond`, `demurrage_cursor`. UPDATE/DELETE triggers abort on journal tables; only `wwaa_ledger.post()` writes.

**C.2 Account kinds.** `spendable` is the only demurrage base [spec p.158]. Exempt: `hold`, `carry_lien` [brief], `dispute_reserve`, `payable`, `suspense`, `bond`, `collector`, `commons_reserve`, `audit_pool`, `issuer` (contra, equals -N).

**C.3 Transactions**

| op_kind | Debit to credit | Binds / guard |
|---|---|---|
| ISSUE_FIXTURE | issuer to spendable | genesis only [poc] |
| BOND_POST / BOND_RELEASE | spendable to bond, back | bond_terms_digest; no open case |
| HOLD_LOCK | spendable to hold and carry_lien | term_cid, dispatch digest [spec p.275] |
| HOLD_CAPTURE / HOLD_RELEASE | hold to payee or payer; lien to collector, rest to payer | predicate result; UNKNOWN never released on timeout [spec p.38] |
| REFUND | payee to payer | `reversal_of`, funded source |
| PROVISIONAL_HOLD | hold to dispute_reserve | disputed 50 of 400 only [spec p.378] |
| DISPOSITION | dispute_reserve to compensation, cost, release | exactly exhausts the reserve [spec p.380] |
| RIGHTS_FEE_SPLIT | payer to payables 7,000,000 / 1,680,000 / 1,120,000; commons_reserve 200,000 | key = utilization_event_id; binds use receipt, SPINE-BOM revision (pool weights 60/40), royalty_policy_digest [spec p.416] |
| PAYOUT | payable to spendable | payout terms |
| DEMURRAGE_SWEEP | spendable to collector | policy revision, interval, balance_version, accrual key [spec p.159] |
| BOND_FREEZE / BOND_SLASH | bond to dispute_reserve to payable(claimant) | decision_ref (C.6) |

- Allocation is integer largest-remainder, ties by beneficiary id. Test vector: 15,000 gives 10,500 / 1,890 + 630 / 1,680 / 300 [spec p.127].
- The 2% reaches `commons_reserve` only under the accepted demo tariff, else `audit_pool` [spec p.143].
- A BOM or DERIVED_FROM edge alone posts nothing [spec p.108].

**C.4 Block** (JCS, SHAKE256-512 [spec p.441], tag `wwaa-poc/checkpoint/v1`)

- [spec p.464]: issuer, log_namespace, branch_id, epoch, sequence, previous_checkpoint_digest, hash_suite, omniroot, history_root, history_size, compartment_manifest_digest, covered_stream_position, status, issued_at.
- [poc]: state_digest, validator_set_digest, block_time, signatures[].
- history_root: the block's ordered events; leaf H(0x00 || JCS), node H(0x01 || L || R), count bound, last leaf never duplicated [spec p.485].
- omniroot: same tree over compartment leaves {label, schema, revision_root, blinding} [spec p.242]: postings, holds-disputes, rights, demurrage, policy-epoch, decisions.

**C.5 Propose, verify, sign**

1. Keyless sequencer orders envelopes, fixes block_time, executes in a savepoint, sends ops plus the proposed body.
2. Each validator:
   - requires sequence = head + 1;
   - persists its vote before signing and refuses different bytes at that coordinate;
   - re-verifies envelopes and re-executes on its own replica;
   - needs a byte-identical body, then signs SLH-DSA-SHAKE-128s;
   - applies on final.
3. Two signatures: ISSUED_FINAL. Fewer: nothing commits, ops stay UNKNOWN, only identical bytes are re-proposed.

**C.6 Watchtower**

- **Sole predicate** [spec p.104]: both signatures verify under one authorized key; same (issuer, log_namespace, branch_id, sequence); different body digests.
- **Coverage** [poc]: validator votes, and the host's stay-evidence slot (telemetry proof against the co-signed receipt).
- **Bond terms pre-authorize**: duty (one statement per coordinate), fixed remedy, cap = pledged cover minus encumbrances, claimant destination, response window, appeal.
- **Flow**: evidence op with both statements; validators re-verify; BOND_FREEZE plus decision record {duty, evidence, finding, party, authority, amount, remaining limits, appeal} [spec p.163]; BOND_SLASH after the window.
- **No instant slashing** [spec p.63]; a shortfall stays a visible claim.
- **Everything else** (missing proof, contradictions at different coordinates, compromise claims, damage amounts) becomes a dispute: the proof establishes the predicate, not downstream damage [spec p.163].

**C.7 Demurrage** (`wwaa_core.demurrage_q64`)

| | `accrue_segment` [spec p.159] | Share index [brief], not in spec |
|---|---|---|
| Math | `divmod(B*num*elapsed + carry, den*period)` | `shares, carry = divmod(balance << 64, index)`; `index = ceil(index*(den-num)/den)` per period |
| Posting | fee and cursor in one tx, before mutation | on touch: fee = balance - ((shares*index + carry) >> 64) |
| Tests | SYS-T03: fee 1,000,000; 999 / 500 / 1. SYS-T04: 500,000 + 449,750, close 899,050,250 [spec p.526] | matches SYS-T03 only with a ceil index; floor overcharges 1 unit (computed) |

Hold carry is pre-funded into `carry_lien` with the same math [poc]. At the fixture rate, the 60-day 10,000 KNC sham hold pays 582.637378 KNC, the same as not hiding.

**C.8 Invariants after every block**

1. Each tx balanced per asset; `issuer` = -N; N changes only at issue.
2. No negative non-issuer account; kind totals equal projections.
3. Dispositions exhaust reserves; frozen plus slashed never exceeds pledged bond.
4. One allocation per utilization event, summing to G.
5. Sweep debit equals collector credit; `(shares*index + carry) >> 64` equals the journal balance.
6. Replays post nothing.
7. Chain continuous; two enrolled signatures; signers' state_digests equal.

**OPEN RISKS**

- 128s votes are slow on this CPU: budget blocks per act or miss 60 seconds.
- history_root is per block, not the spec's cumulative history; no consistency proofs; blinding hides nothing from validators.
- One operator runs every validator [spec p.241]; triggers do not stop a database administrator [spec p.126].
- Honest holds also pay carry; the broker must count the lien inside `all_in_asset_limits` (cross-appendix). For Act 1 that is about 1 KNC on 500.
- Time is sequencer-proposed block_time; validators check only monotonicity; the slash window is compressed.

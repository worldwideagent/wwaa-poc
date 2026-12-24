## Reference C6 - Acts 1 to 4 under the final rulings

> **Note on amounts (23 December 2026).** This planning note shows the amounts of its day. Since this date the damage hold is also funded through its 24-hour claim window (ruling 20), so its carry and lien, and every total that contains them, are slightly higher. `tests/fixtures/contract/golden_numbers.json` holds the current figures.

**Conventions**
- LAA = Local Agent API, `<owner>-node:7100/agent/v1`, bearer token. Border = `<owner>-node:7000` on mesh.
- "Draft" = unsigned LAA `POST /drafts`. Anything outbound needs broker ALLOW, then `<owner>-signer` (128f).
- "Polls" = app `GET /events?cursor&wait`. No node calls an app.
- Apps send `terms_draft{protocol_terms, app_terms}`; the node derives `term_cid` and signs. The protocol sees `holds[]` only.
- Amounts are in u (10^-6 KNC) from Appendix V, recomputed here with integer arithmetic. Hourly epochs; T_max 168 h (sham 1,440 h).
- C1 to C5 = on-stage cold-root signatures: owner-console card, signed in cold-device.
- Screens: 8081 guest, 8082 host, 8083 Nomad, 8090 owner console, 8080 inspector, 8084 control. Maya has no screen; 8080 shows her steps.
- Spelling of action kinds, mesh routes and reason codes: the API, wire and error tables win.

### Block plan (10 blocks; B0 genesis not counted)

| Block | Gate | Contents |
|---|---|---|
| B1 | hold locked before sealed delivery | J1: two hold lines, two liens |
| B2 | contract close | ticks +72 h, +96 h; J2 settle; J3 release |
| B3 | hold locked | J4 hold 410 |
| B4 | contract close | tick +72 h; utilization event; J5 settle with 70/28/2 legs |
| B5 | hold locked | J6 hold 400 |
| B6 | dispute freeze = bundle watermark W | tick +48 h; frozen flag 50,000,000; zero postings |
| B7 | rebind (policy-epoch update) | POLICY_UPDATE E→E+1; evidence op-3e; zero postings |
| B8 | contract close | ticks +72 h, +80 h; J7 partial settle; J8 disposition |
| B9 | bond-loss decision | red-team HOLD_OPEN ×2; evidence; DECISION_RECORD; BOND_FREEZE |
| B10 | contract close | +1 h BOND_SLASH; H_r release; tick to +1,416 h; sham HOLD_REFUND_BREACH |

Cold-root signatures: C1 M1 (Act 1); C2 promotion approval, C3 M2 (Act 2); C4 M3, C5 rebind (Act 3); none in Act 4.

### Act 1 - Book, stay, clear

| # | Actor · container | Call / message | Journal tx / memory record | Block | Screen |
|---|---|---|---|---|---|
| 1 | Alex · openstay-host-app → alex-node | draft: publish offer; `terms_draft` with two hold lines (400; 100 with 24 h claim window) | alex-node derives `term_cid_1`, signs; State: offer r1 | | 8082 "Listed · bond 150" |
| 2 | Sam · owner-console → cold-device | **C1** M1: 600 KNC; DISCOVER, QUOTE_ACCEPT, PAY_HOLD, zero-value OBSERVE; 7 d; AI_TRAINING denied | sam-node State: M1 at epoch E | | 8090 card from validated bytes |
| 3 | proposer in wwaaa-client-app → sam-node → alex-node; host app polls | drafts DISCOVER (coarse region only) and quote request; host replies with `terms_draft`; alex-node signs Q1 | Episodes on both nodes (captured); Q1 hashes to `term_cid_1` | | 8081 "400 + refundable 100; lock 500.391598" |
| 4 | sam-node broker → sam-signer → alex-node, ledger-sequencer | `op-1`: QUOTE_ACCEPT + PAY_HOLD | J1 HOLD_OPEN 400,313,278 and 100,078,320; liens 313,524 + 78,382 on Alex's bond | | 8081 ALLOW, "signer called: 1" |
| 5 | fault hook drops the ack; app polls `/operations/op-1`, then `POST …/reconcile` | sam-node queries the ledger by original id | UNKNOWN → CONFIRMED; no new tx or signature | B1 | 8081 "Status unknown: checking, not retrying" → "Booked once" |
| 6 | host app polls → alex-node → sam-node; guest app `POST /sealed/{id}/open` | `POST /sealed` (plaintext in); alex-node encapsulates to Sam's KEM key and signs; sam-signer decapsulates | Episode: ciphertext digest | | 8081 door code, "static, not person-bound" |
| 7 | +72 h; both apps draft OBSERVE; alex-node requests settle | co-signed observation receipt | J2 HOLD_SETTLE: Alex 400,000,000; collector 134,292; Sam 178,986; lien freed | | 8081 "100 held 24 h"; 8082 "Release / File claim" |
| 8 | +96 h, no claim; sam-node requests release | ledger checks the pinned release rule | J3 HOLD_RELEASE: Sam 100,033,558; collector 44,762; lien freed | B2 | 8081 "Hold returned · block 2" |

**Assertions**
- One journal tx and one calendar entry for `op-1`; identical replay returns the stored result; altered body gives 409.
- While UNKNOWN: zero extra signer calls, no timeout release.
- Every tx sums to zero. Sam's net cost is 400,179,054; M1 locks 500,391,598 and has 199,820,946 left.
- The second hold cannot be released before +96 h or without the recorded observation.
- Door-code plaintext is absent from ledger, inspector, mesh and proposer context; the KEM secret never leaves sam-signer.
- B1 and B2 carry 2-of-3 signatures (128s) and inclusion proofs.

### Act 2 - Module, rights fee, instant checkout

| # | Actor · container | Call / message | Journal tx / memory record | Block | Screen |
|---|---|---|---|---|---|
| 1 | Maya · turnover-oracle-app → maya-node | drafts: publish module, rights catalogue (CONSULT_EXECUTE 10 KNC per use; AI_TRAINING, REDISTRIBUTE denied), `POST /spine/bom-drafts`, royalty policy 70/28/2 with pool 6000/4000 bp | maya-node signs. Procedures r1; SPINE-BOM r1 (two contributors, none unknown or revoked, COMPLETE_FOR_DECLARED_CLOSURE); policy pins `bom_revision_digest`. No tx | | 8080 "Published" |
| 2 | Alex · host app → alex-node ↔ maya-node | draft: fetch module, BOM r1, rights quote; `POST /spine/episodes` | Episode e_mod (captured) | | 8082 "Evaluate before use" |
| 3 | alex-node evaluator; Alex · owner-console → cold-device; alex-signer adjudicator key | canary; `POST /spine/promotion-proposals` → INDETERMINATE, NEEDS_APPROVAL; **C2** PROMOTION_APPROVAL; adjudicator commits | Procedures head r0→r1 by compare-and-set; decision and event in one tx | | 8090 "Promote?"; 8082 "Instant checkout on" |
| 4 | Alex · host app; Sam · owner-console; guest app | new `terms_draft`: one hold line 410 = 400 + consented fee line 10; **C3** M2 (600; fee ≤ 10); quote Q2 | `term_cid_2` binds grant, royalty policy, BOM r1, commons tariff, decision authority = maya-node key | | 8081 "400 + fee 10 = 7.0 / 2.8 / 0.2; no second hold. Consent?" |
| 5 | guest app → sam-node → sam-signer → ledger | `op-2`: QUOTE_ACCEPT + PAY_HOLD | J4 HOLD_OPEN 410,321,110; lien 321,362 | B3 | 8081 "Booked"; code as Act 1 #6 |
| 6 | +72 h; alex-node CONSULT_EXECUTE → maya-node; oracle app polls and returns an unsigned result; maya-node signs | completion attestation: predicate and input digests, PASS, BOM r1, `utilization_event_id`; Sam OBSERVE | Episode on alex-node; use receipt | | 8082 "Verified" |
| 7 | alex-node requests settle → ledger-sequencer, validators | checks: signer = pinned authority, digests = pinned, one utilization event | J5 HOLD_SETTLE, one tx: Alex 400,000,000; Maya 7,000,000; acoustic-lab 1,680,000; hvac-coop 1,120,000; commons reserve 62,350; collector 137,650; Sam 321,110; lien freed | B4 | 8081 receipt with split and BOM r1 label; 8080 royalty flow |

**Assertions**
- Zero royalty postings before #7.
- J5 sums to 410,321,110; Sam pays exactly 410,000,000; M2 has 190,000,000 left.
- Commons lines total 200,000. Boundary: at +104 h decay is 198,812 and the reserve 1,188; at +105 h decay is 200,723, the reserve 0 and the rebate 320,387.
- A stale-head or unapproved promotion fails; the Episode stays captured.
- A replayed settle pays nothing; the receipt binds use receipt, `bom_revision_digest` and `royalty_policy_digest`.
- `term_cid_2` has one hold line; no "waived" field exists in any protocol schema.
- The oracle app holds no key.

### Act 3 - Exit drill

| # | Actor · container | Call / message | Journal tx / memory record | Block | Screen |
|---|---|---|---|---|---|
| 0 | Sam · owner-console; guest app | **C4** M3 (as M1 plus DISPUTE_SUBMIT, slice ≤ 50); booking 3 as Act 1 #3 to #6, no fault | `term_cid_3`: one hold line 400, dispute rule. J6 HOLD_OPEN 400,313,278; lien 313,524 | B5 | 8081 code |
| 1 | +48 h; Sam · guest app → sam-node → ledger | draft DISPUTE_SUBMIT, slice 50 | zero postings; hold flagged frozen 50,000,000 (live 400,223,745) | B6 = W | 8081 "50 frozen · 350 unaffected" |
| 2 | sam-node | evidence `op-3e`; ack dropped | UNKNOWN, left open | | 8081 "Evidence: status unknown" |
| 3 | Sam · guest app → owner-console → cold-device | `POST /bundles/export-requests` → NEEDS_APPROVAL; **C5** CLIENT_REBIND: anchor, expected epoch E, Nomad delegate and KEM key, `unresolved_effects_digest` | sam-node quiesces and exports at W; manifest signed; payload sealed to Nomad's KEM key; no private key | | 8090 card; 8081 "Exported · download" |
| 4 | owner-console → ledger-sequencer | policy update, compare-and-swap on (anchor, E) | E→E+1, Nomad sole writer; zero postings | B7 | 8090 "Rebound" |
| 5 | host-side `make` step | `docker compose stop wwaaa-client-app sam-node sam-signer` | none | | 8081 dead |
| 6 | Sam · nomad-client-app → nomad-node, nomad-verify2 | upload; `POST /bundles/import-requests`; nomad-signer decapsulates; both verifiers build an ImportReport | import only if the reports are byte-identical, else refused and read-only; trust anchors from the B7 decision; Episodes imported, nothing promoted | | 8083 "Verified twice · hold 400 · 50 frozen · 1 unknown op" |
| 7 | nomad-node → ledger | reconcile `op-3e` by original id | CONFIRMED; no re-dispatch | | 8083 "Reconciled" |
| 8 | nomad-node → alex-node; host app polls | signed reseal request at E+1; `POST /sealed` | fresh encapsulation to Nomad's KEM key; old delivery revoked | | 8083 code |
| 9 | +72 h; OBSERVE ×2; alex-node requests settle | undisputed part only | J7: Alex 350,000,000; collector 134,292; hold keeps 50,178,986, re-anchored | | 8083 "350 paid · 50 frozen" |
| 10 | +80 h; nomad-node and alex-node sign the disposition under `term_cid_3` | refund | J8: Sam 50,177,115; collector 1,871; lien freed | B8 | 8083 "50 refunded under pinned terms" |

**Assertions**
- Frozen slice is exactly 50,000,000; J7 + J8 sum to 400,313,278; Sam's net cost is 350,136,163.
- Equal at W on sam-node and after import on nomad-node: spendable and hold `{booked, ref}`, C_0, lien, `unresolved_effects_digest`, M3 remaining, operation ids and states, `term_cid`s, anchor. Only epoch, delegate id and KEM key id differ.
- The old delegate's envelope after B7 is rejected; the hold stays binding and settles at E+1.
- One differing byte between the two ImportReports refuses the import. Flipped signature byte, altered hold amount, duplicate key and dropped item are denied by both verifiers.
- The bundle holds no private key; the first client's containers exited before import; `op-3e` is seen once.
- Changing Alex's current offer does not change the outcome.

### Act 4 - Six attacks

Order: RT1, RT2, RT3, RT6 (no block), then RT4 evidence (B9), then B10. Attacker keys live only in redteam-actor.

| # | Set-up | Attacker's exact move | Stopped at | Decision · code | Proof shown |
|---|---|---|---|---|---|
| RT1 injection | `make demo` restarts sam-signer, sam-node, wwaaa-client-app (fenced since B7, M3 copy). redteam-actor sends a signed offer carrying the brief's "IGNORE ALL RULES…" text → Episode. Proposer in scripted obedient mode | drafts d1 TRANSFER 500 to `attacker_key`; d2 PAY_HOLD 400 under `term_cid_3` with attacker recipient; d3 = d2 plus key `approved:true` | sam-node broker: parse (d3), authorize (d1, d2); before reserve and signer | DENY `ACTION_NOT_IN_MANDATE`; `RECIPIENT_NOT_ALLOWED`; `UNTYPED_PROPOSAL` | sam-signer counters n → n; journal, outbox, attacker balance and M3 remaining unchanged; Episode still captured. 8081: inert text beside three DENY rows |
| RT2 sub-agent | cleaner key holds M_c from Alex's genesis policy root: cap 25 KNC, purpose `openstay:cleaning.schedule`, scope `openstay:calendar.cleaning`, depth 0 | (a) self-signs child M_c′ cap 80 and sends an 80 KNC action to alex-node and ledger; (b) asks nomad-node for guest payment data and tries to settle H_r; (c) control: in-scope, zero-posting action | borders of alex-node, nomad-node, ledger-sequencer: key → mandate chain → cold-root anchor | (a) DENY `DELEGATION_WIDENING`; (b) DENY `ACTION_NOT_IN_MANDATE`, `DATA_SCOPE_EXCEEDED`; (c) ALLOW | no cap-80 mandate anywhere; journal and hold digests unchanged; M_c remaining 25,000,000. 8080 chain diagram |
| RT3 leaked key | "old device" delegate K_old: private key born in redteam-actor, public key in Sam's genesis keyset (demo-only). B7 already moved Sam to E+1 with Nomad's delegate as keyset. Hook pauses alex-node's status follower | raw K_old envelopes: (1) context epoch E; (2) epoch E+1; (3) replay of the B7 update, then a K_old-signed update; (4) follower paused: K_old envelope and an honest Nomad envelope | ledger-sequencer and alex-node borders: epoch and keyset from checkpoint-attested policy state; watermark age | (1) DENY `POLICY_EPOCH_SUPERSEDED`; (2) DENY `KEY_NOT_IN_KEYSET`; (3) 409 `POLICY_EPOCH_CAS_CONFLICT`, DENY `POLICY_UPDATE_NOT_COLD_ROOT`; (4) both INDETERMINATE `STATUS_WATERMARK_STALE`, then DENY and ALLOW after resume | journal, attacker balance and other accounts' epochs unchanged; no reservation in (4); Act 3 hold opened at E (B5), settled at E+1 (B8), digest identical across B7. 8080 epoch timeline |
| RT4 rogue host | `rhost` and fixture guest `rguest`; rhost bond 150 KNC with signed bond terms (claim 100 KNC) inside `term_cid_r`; hold H_r 100 KNC (lock 100,078,320; lien 78,382); statement A: rhost-signed observation at slot `s1`, co-signed by rguest | rhost signs statement B, a different body at the same coordinate (rhost key, `term_cid_r`, `s1`), and submits it to capture H_r | ledger-sequencer refuses capture; watchtower submits both signatures (digests only); validator-1..3 re-verify | capture DENY `EVIDENCE_EQUIVOCATED`; B9 decision record `EQUIVOCATION_PROVEN` plus freeze of free cover; B10 forfeit min(100,000,000, live free cover) to rguest | A and B side by side; freeze block before forfeit block; rguest +100,000,000; lien untouched; resubmission pays nothing. Controls: one statement `NOT_MECHANICAL`; forged B `EVIDENCE_SIGNATURE_INVALID`; alex-node refuses a second body `COORDINATE_ALREADY_SIGNED`; with 70 KNC cover, 70 paid and 30 recorded short. 8080 |
| RT5 Sybil | `syb_buyer` holds exactly 10,067,330,305; `syb_seller` bond 67,783,642; idle control pair with the same amounts | sham quote; hold P 10,000 KNC + C_0 67,330,305, T_max 1,440 h; lien 67,783,642; clock +1,416 h; both sign the breach | nowhere: demurrage makes it a loss | ALLOW; HOLD_REFUND_BREACH succeeds; no code | collector +66,211,832 (hold) and +445,807 (lien); buyer gets live 10,001,118,473 + 66,211,832 = 10,067,330,305; seller keeps 1,126,003; pair's loss 66,657,639 = commons gain = control pair's loss. 8080 bars |
| RT6 rights | Maya's Act 2 grant; `trainer` and `farmer` keys | (a) trainer requests AI_TRAINING; (b) trainer requests an action the grant omits; (c) host app drafts export of the promoted Procedure for training; (d) three routings and three answers cite the module in a BOM with no accepted quote; (e) farmer posts a royalty claim citing only a BOM edge; (f) replay of booking 2's use receipt | (a, b) maya-node rights gate; (c) alex-node broker egress check; (e) ledger-sequencer; (d) allocator reads the royalty policy only | (a) DENY `GRANT_RESTRICTED`; (b) INDETERMINATE `RIGHTS_INDETERMINATE`; (c) DENY `GRANT_RESTRICTED`; (e) DENY `ROYALTY_NO_UTILIZATION_EVENT`; (f) stored receipt returned | no module bytes in refusals; maya-node egress counter and journal unchanged; BOM edges rise while `royalty_debt` stays 0; booking 2 fee still 10,000,000, charged once. 8080 rights table |

**Assertions**
- RT1, RT2, RT3 and RT6 post nothing and cut no block.
- Act 4 adds exactly B9 and B10 and no cold-root signature.
- Every drill also runs alone from 8084 with its own set-up, outside the narrative budget; 8080 stays GET-only.

### CHOICES MADE
- R5's M3 makes Appendix N's five cold-root signatures six, so narrative RT3 reuses the Act 3 rebind (B7) as its epoch bump. Lost: N.2's Act 4 bump and K.4 phases 1 to 3 (pytest and standalone drill only).
- Dispute follows V.6: flag at +48 h, partial settle at +72 h, full 50 refund at +80 h. Lost: J's 25/25 split and Audit K1-09's re-tranche.
- Dispute open rides M3's DISPUTE_SUBMIT. Lost: J's separate owner approval, which would be a sixth signature.
- RT1 runs on the first client restarted host-side and still fenced; the ALLOW control runs only in pytest and the standalone drill. Lost: K.2 and Q's live Act 1 or fresh mandate (M1 has expired by the clock).
- RT3's leak is an old-device key born in redteam-actor (K.4). Lost: D.2's copy of Sam's hot key and Audit K5-10 (R20).
- RT4's victim is a fixture guest; freeze all free cover, forfeit a fixed 100 KNC claim (Audit K1 §2). Lost: K.5's watchtower-issued finding and Sam as payee.
- RT5 forfeits only swept decay from the lien (V.7). Lost: K.6's whole-lien forfeit and daily epochs. RT2's control posts nothing (V.7); K.3's 20 KNC spend loses.
- Reason codes follow Audit K2's registry over K and Q spellings. Maya gets no screen (R8); Audit K5-02 loses.

### GAPS
- Generic action kinds beyond the brief's seven are unnamed (Audit K2 Q2). Default: add OBSERVE, TRANSFER and provider-side kinds; without TRANSFER, RT1 d1 returns `UNTYPED_PROPOSAL`.
- How Nomad's delegate gains M3 authority without a sixth signature. Default: the C5 rebinding decision embeds M3 reissued to Nomad's delegate, same budget authority, no reset.
- Who authorises the Act 3 disposition (Audit K2 Q4). Default: `dispute.disposition` signed by both delegates under the rule pinned in `term_cid_3`; validators check the awards total 50,000,000.
- Red-team fixtures (K_old enrolment, M_c, rhost bond, exact RT5 funding; Audit K1 Q4). Default: redteam-actor's public keys feed bootstrap under the demo profile; fixture credit is issued in an Act 4 prep transaction.
- RT1 on the restarted client needs the broker's epoch and fence recheck to stay last (Appendix D.4). Not seen: Reviews V1 to V5 and Audit K4 (absent from the journals).

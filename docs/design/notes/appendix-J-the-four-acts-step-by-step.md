## Appendix J - The four acts, step by step

Acts 1 to 3; Act 4 is a separate appendix.

**Conventions**
- LAA is the Local Agent API (app to its own node): `POST /agent/v1/drafts` (unsigned DraftIntent [spec p.555]), `GET /agent/v1/operations/{id}`, `POST .../reconcile`, `GET /agent/v1/sealed/{id}`, `POST /agent/v1/bundles/export|import`.
- LAA paths, action names, `/vouch/v1/holds...` and `/ledger/v1/policy-updates` are [poc] placeholders; the API appendix wins on spelling. `/wwap/...` and `/spine/...` are [spec p.101].
- Every draft passes broker, then signer (128f), before leaving a node [user]. "Owner" means a cold-root (128s) signature on owner-console.
- Phones: 8081 guest, 8082 host, 8083 nomad, 8090 owner, 8080 inspector. Maya has no UI port, so her moments show in the inspector.
- Blocks [poc]: B0 is the genesis fixture (funding, Alex's 150 bond, epoch E). Then seven: B1-B2, B3-B4, B5-B7. Journal rows commit at once; counterparties act only on block inclusion, because the sequencer is keyless.
- One fresh mandate per act (M1 to M3) [poc]: a single 600 budget cannot cover three bookings.
- "Checkout timeout" is read as booking checkout (accept plus pay), matching FLW-T04 [spec p.580].

### Act 1 - Book, stay, clear

| # | Actor · container | Call / message | Ledger tx / SPINE record | Phone |
|---|---|---|---|---|
| 1 | Alex · openstay-host-app → host-node | draft `PUBLISH_LISTING`; served at `GET /wwap/manifest` | State: listing r1. `term_cid_1` pins stay 400, damage hold 100, Type 2 OPTIMISTIC 24 h window, dispute policy [spec pp.369, 377] | 8082: "Listed, bond 150" |
| 2 | Sam · owner-console | M1: 600; DISCOVER, QUOTE_ACCEPT, PAY_HOLD; 7 d; train DENY [brief]; plus zero-value `CHECKOUT_ATTEST` [poc] | guest-node State: M1 at epoch E | 8090: approval card built from validated bytes [CLI-008] |
| 3 | proposer · wwaaa-client-app → guest-node → host-node | drafts `DISCOVER` (coarse region only), `QUOTE` → `POST /wwap/v1/quotes`; host webhook → host app → signed Q1 | Episodes on both nodes (captured, not believed); term bytes hash to `term_cid_1` [CLI-013] | 8081: "400 + refundable 100; lock 500 + C_0a + C_0b" |
| 4 | same → guest-signer → ledger-sequencer | one op `op-1` (`QUOTE_ACCEPT` + `PAY_HOLD`); host calendar ack via `POST /wwap/v1/consultations`; `POST /vouch/v1/holds` | J1: Sam → H1 400 + C_0a; Sam → H2 100 + C_0b; Alex bond → liens L_a, L_b | none yet |
| 5 | demo fault hook drops the J1 ack [poc] | op marked DISPATCHED/UNKNOWN; app polls `GET .../op-1`, then `reconcile` → `GET /wwap/v1/operations/op-1` at ledger | No new tx; budget still reserved [CLI-007]. Identical replay returns stored result; altered body gives 409 problem+json [spec pp.87, 470]. **Block B1** | 8081: "Status unknown: checking, not retrying", then "Booked once, paid once" |
| 6 | host-node (J1 in B1) → webhook → host app → draft `ACCESS_RELEASE` | FrodoKEM-640-SHAKE to guest KEM key, SHAKE256 KDF, ChaCha20-Poly1305; AAD is booking, `term_cid_1`, interval [brief] | Episode: ciphertext digest. guest-signer decapsulates; plaintext goes to UI only, never proposer context | 8081: door code, labelled static, not person-bound [spec p.279] |
| 7 | clock +2 d; Alex `CHECKOUT_OBSERVE`; Sam `CHECKOUT_ATTEST`; host-node `POST .../H1/settle` | co-signed checkout receipt | J2: H1 → Alex 400; → commons D_a; → Sam C_0a − D_a; L_a released. H2 window opens | 8081: "100 held 24 h"; 8082: "Release now / File claim" |
| 8 | clock +24 h, no claim; ledger maturity rule, validators re-execute [poc] | none | J3: H2 → Sam 100 + C_0b − D_b; → commons D_b; L_b released. **Block B2** | 8081: "Hold returned, block #2" |

**Assertions**
- Exactly one journal row and one calendar reservation for `op-1`.
- While UNKNOWN: zero extra signer calls and no timeout release [CORE-09].
- Every tx sums to zero: Sam −400 − D_a − D_b, Alex +400, liens zero.
- H2 release is refused before +24 h or without a recorded checkout observation [spec p.377].
- Door-code plaintext is absent from ledger, inspector and mesh; other keys fail to decapsulate.
- B1 and B2 carry 2-of-3 signatures with inclusion proofs.

### Act 2 - Module, royalty, instant checkout

| # | Actor · container | Call / message | Ledger tx / SPINE record | Phone |
|---|---|---|---|---|
| 1 | Maya · turnover-oracle-app → maya-node | draft `PUBLISH_MODULE`: manifest, terms, rights catalog (remote process 10/use; evaluate one free canary; train DENY [spec p.107]) | Procedures r1. **SPINE-BOM r1** [spec p.224]: manifest digest, evidence-graph root and timestamp, depth 1, node limit 2, contributors acoustic-lab 0.6 and hvac-coop 0.4, unknown and revoked empty, label complete-for-declared-closure. `royalty_policy_digest` 70/28/2, non-cascading [spec p.127]. No tx [RGT-008] | 8080: "Published" |
| 2 | Alex · host app → host-node → maya-node | draft `INGEST_MODULE`; `POST /wwap/v1/quotes` (Q_mod); `POST /spine/v1/episodes` | Episode e_mod: spec, BOM r1 digest, Q_mod | 8082: "Evaluate before use" |
| 3 | host-node evaluator, adjudicator; Alex · owner-console | canary under the evaluate grant; `POST /spine/v1/promotions` (expected head r0, op key) → APPROVAL_REQUIRED → owner approves → adjudicator key commits | Procedures head r0 → r1, decision and outbox in one tx [spec pp.87, 469] | 8090: "Promote?"; 8082: "Instant checkout on" |
| 4 | Sam · owner-console, then wwaaa app | M2 (600; rights fee ≤ 10); draft `QUOTE` → Q2: stay 400 + fee 10, no damage hold, Type 1 DETERMINISTIC | `term_cid_2` binds license, royalty policy, BOM r1, commons tariff [spec pp.135, 369] | 8081: "Fee 10 = 7.0 / 2.8 / 0.2. Consent?" |
| 5 | wwaaa app → guest-node → ledger | `op-2` accept plus pay | J4: Sam → H3 410 + C_0; lien L. **Block B3**; door code as Act 1 step 6 | 8081: "Booked" |
| 6 | clock +2 d; host `COMPLETION_CLAIM` (telemetry hashes); Sam `CHECKOUT_ATTEST`; host-node → maya-node `POST /wwap/v1/consultations` → oracle app | Maya-signed attestation: predicate and inputs digests, PASS, BOM r1, utilization_event_id | Episode on host-node | none |
| 7 | host-node `POST .../H3/settle` | validators check bindings and one utilization event [CORE-20] | **Block B4**, tx J5: Alex 400; Maya 7.0; acoustic-lab 1.68; hvac-coop 1.12; commons reserve max(0, 0.2 − D_elapsed); collector D_elapsed; Sam C_0 − D_elapsed + min(0.2, D_elapsed); L released. Receipt binds use receipt, BOM r1, policy digest [spec pp.416, 463] | 8081: "Instant checkout, rebate"; 8080: payout table |

**Assertions**
- Zero royalty postings before step 7.
- J5 sums to 410 + C_0; fee lines are exactly 7,000,000 / 1,680,000 / 1,120,000 micro-KNC.
- Commons lines total max(0.2, D_elapsed).
- A stale-head or unapproved promotion fails and the Episode stays captured.
- A replayed settle pays nothing.
- No damage hold exists.

### Act 3 - Exit drill

| # | Actor · container | Call / message | Ledger tx / SPINE record | Phone |
|---|---|---|---|---|
| 0 | setup | M3; booking 3 as Act 1 steps 3-6, no fault | `term_cid_3` pins heating credit: 25 per out-of-band night, cap 50 [poc]. J6: H4 400 + C_0. **Block B5** | 8081: door code |
| 1 | clock +1 d; Sam · wwaaa app → owner-console → ledger | draft `DISPUTE_OPEN` (case_intent, scope 50 [spec p.559]) → outside M3 → owner exact approval → `POST .../H4/provisional-holds` | J7: H4 split 350 undisputed / 50 disputed, with owner_ack_digest and expires_at [DSP-005, DSP-006] | 8081: "50 frozen, 350 unaffected" |
| 2 | guest-node | `DISPUTE_EVIDENCE` op-3e, ack dropped | UNKNOWN left open on purpose [CLI-024] | "Evidence unknown" |
| 3 | Sam · wwaaa app → owner-console | draft `EXPORT_BUNDLE` → owner signs rebinding_decision: anchor, expected epoch E, nomad delegate and KEM key, unresolved_effects_digest [spec p.576] | guest-node quiesces and exports at watermark W [spec p.370]: terms, M3, approval, receipts, op table, H4, disputed slice. Manifest signed; payload sealed to nomad KEM key; no private keys | 8081: "Exported" |
| 4 | owner-console → ledger | `POST /ledger/v1/policy-updates`, CAS | E → E+1, nomad sole writer, zero postings. **Block B6** | 8090: "Rebound" |
| 5 | host-side demo driver | `docker compose stop wwaaa-client-app guest-node guest-signer` | none | 8081 dead |
| 6 | Sam · nomad-client-app → nomad-node | `bundles/import` | Verify signature, digests, terms hash, decision in B6; catch up past W; Episodes imported, nothing promoted. Report: "sealed code unreadable" [CLI-T08] | 8083: "Hold 400, 50 frozen, 1 unknown op" |
| 7 | nomad-node | `GET /wwap/v1/operations/op-3e` with the original id | CONFIRMED, no re-dispatch [CLI-019] | "Reconciled" |
| 8 | nomad-node → host-node → host app | signed reseal request (E+1) → `ACCESS_RELEASE` | Fresh FrodoKEM encapsulation to nomad key; old delivery revoked | 8083: door code |
| 9 | checkout; nomad `DISPUTE_RESOLVE` | pinned policy over committed telemetry (night 1 out of band) | J8: Alex 350; disputed → Sam 25, Alex 25 [spec p.380]; commons D; Sam C_0 − D. **Block B7** | 8083: "25 credit under pinned terms" |

The undisputed 350 follows its own payment condition and settles at checkout; it is never frozen [spec p.380].

**Equality checks** (W on guest-node against post-import on nomad-node; ledger before against after B6): spendable, H4 (350 + 50), C_0, lien, unresolved_effects_digest, M3 remaining, op ids and states, term_cids, anchor. Only epoch, delegate id and KEM key id differ.

**Assertions**
- The old delegate's envelope after B6 is rejected; H4 stays binding [CRY-033].
- Guest containers have exited and nomad finishes alone.
- The bundle holds no private key.
- op-3e is seen exactly once.
- Mutating the host's current terms leaves the outcome unchanged [CLI-014].
- The disposition totals exactly 50.

**OPEN RISKS**
- The brief's mandate (600; three actions) covers neither three bookings nor checkout attestation, dispute or export. Per-act mandates and owner exact approvals are our additions.
- The fault hook is a demo-only surface inside protocol code. It must default off and show in the inspector.
- Decaying escrow and disputed funds contradicts SYS-009 [spec p.158]. The commons 2% and the fee offset are brief extensions.
- The scenario runner has no Docker socket, so the inspector's exit-drill button cannot stop containers. It needs a host-side step or a fenced-node self-exit.
- "Deterministic" covers signatures and bindings over simulated, host-supplied telemetry, and the upstream payees are fixtures. About 7 blocks plus 6 cold-root signatures at 128s also pressure the 60-second target.

## Reference C5 - Test matrix and how each milestone is verified

u = 10^-6 KNC. Names per R7. Money figures are Appendix V's, recomputed here with integer arithmetic; tests compare against the generator's frozen output (R19).

### C5.1 Layout, tiers, markers, targets

| Tier | Where | Select | Holds |
|---|---|---|---|
| fast | one `tests` container, `--network none`; real liboqs; signer as a real subprocess on a Unix socket; ASGI transports; only the clock and `drop_ack_once` injected | `pytest -m "not stack" -W error` | protocol, sdk, verify2, in-process acts and attacks, `boundary/static` |
| app-unit | each app's own image, no network (R18) | `pytest tests/apps/<app>` | app logic, proposer, UI lint |
| stack | one-off `stack-tests` container after `up -d --wait` (R32); HTTP to UIs; attacks through `redteam-actor` | `pytest -m stack` | acts, attacks, drill buttons, `boundary/runtime` |

- **Layout:** `tests/conftest.py` (signature counter, session keys, golden chain); `tests/fixtures/contract/`; `tests/protocol/{crypto,ledger,spine,redteam}/`; `tests/sdk/`; `tests/verify2/`; `tests/apps/<app>/`; `tests/boundary/{static,runtime,canaries}/`; `tests/e2e/` (`test_act1..3.py`, `test_unknown.py`, `redteam/test_rt1..6.py`, `test_drill_buttons.py`).
- **Markers:** `stack`; `crypto kat ledger spine broker apps boundary e2e redteam specfix`; `live` (Ollama, skipped unless configured).

| Target | Runs |
|---|---|
| `setup` | preflight, image build (networked, timed separately), `vol-init`, `bootstrap`, `smoke`, `bench` |
| `smoke`, `bench`, `contracts-check` | liboqs self-test; timings on this Mac; schema, vector and generator drift |
| `test` | `boundaries-static`, `test-apps`, then the fast tier under `timeout 60` |
| `up` | `up -d --wait --wait-timeout 120 --no-build --pull never` |
| `test-stack` | `up`, `boundaries-stack`, `run --rm stack-tests` |
| `boundaries` | `boundaries-static` + `boundaries-stack` |
| `demo` | `up`; narrative through `scenario-runner`; prints C5.5; ledger audit; exit code is the verdict |
| `test-protocol`, `test-sdk`, `test-apps`, `wp WP=<id>` | per-package gates |

### C5.2 Milestone gates

| Gate | Must be green |
|---|---|
| M0 | `setup`. `smoke`: `SLH_DSA_PURE_SHAKE_128S/F` and `FrodoKEM-640-SHAKE` enabled; lengths pk 32, sk 64, sig 7,856 / 17,088, KEM pk 9,616, ct 9,752, secret 16; round trip; flipped byte rejected; `import oqs` offline. `bench` numbers committed. `contracts-check`: JCS, digest-tag and Merkle (n = 0-5, 7, 8) vectors; generator equals frozen file; `ALPHA_Q` inequality holds and fails for +1. Signature counter with canary. B1, B2, B4, B5, B12, B16. `docker compose config -q`. |
| M1 | `test` (Act 1 and lost-ack in-process). `test-stack` (Act 1, lost-ack, B3, B7-B11, B13 file half, B14). `demo` Act 1 on a healthy stack. Viewport walk below. |
| M2 | Act 2 fast and stack; `spine/`, `test_bom.py`, `test_royalty_split.py`; stack receipt carries the BOM revision digest; walk of receipt, modules screen, promotion card. |
| M3 | Act 3 fast and stack; `tests/verify2`; B13 parity half; B15; host-side stop step. |
| M4 | `redteam/test_rt1..6` fast and stack; six buttons on 8084; inspector still GET-only. |
| M5 | Three timed runs of `test` and `demo` (warm narrative at most 60 s, R29); honesty audit (claim-to-test table has no empty cell; banned-claim grep); viewport walk of every screen; five documents; `BOUNDARIES.md` row test. |

M1 walk at 375 by 812, every port: no horizontal scroll, 44 px targets, no external request.

| Port | Must be visible |
|---|---|
| 8090 owner console | mandate card from validated bytes: 600000000 u with asset id and exponent; three actions plus the zero-value observation action; UTC expiry at 7 days; training denied; key fingerprints; policy epoch; exact bytes; per-approval code |
| 8081 guest | "shared: region only"; listing text boxed "from host, unverified"; quote 400 + refundable 100, lock 500.391598, `term_cid`, expiry; draft beside ALLOW, reasons, "Signer called: 1"; "Status unknown: checking, not retrying" then "Booked once, paid once"; door code on tap; "Hold returned, block #2"; rebate 0.178986 |
| 8082 host | "Listed, bond 150"; stay inbox; release-or-claim choice; earnings 400 |
| 8083 Nomad | empty import screen, marked read-only |
| 8084 control | Act 1 run, clock steps, `drop_ack_once` marked demo-only, later acts disabled |
| 8080 inspector | T-accounts with sum-zero badge; draft, broker, signer log; Episodes versus State; blocks 1-2 showing 2-of-3 or 3-of-3, 7,856 B each, verify result; link to 8084; no writing form |

### C5.3 Acts and attacks

Shared helpers: `effects_snapshot()` and `assert_no_effect` (signer requests and signatures, journal, outbox, reservations all +0).

| Case | Assertions (u) | Codes | Superseded in J, K or H |
|---|---|---|---|
| Act 1 | Intent `term_cid` equals quote. Open: stay lock 400,313,278 (C_0 313,278), lien 313,524; second hold lock 100,078,320 (C_0 78,320), lien 78,382; total 500,391,598; M1 left 99,608,402. Lost ack: one journal tx, one reservation, signer +0, identical replay returns stored result, altered body 409, no timeout release. Sealed delivery only after block 1; plaintext absent from ledger, inspector, mesh; decapsulation in `sam-signer` only. +72 h: collector 134,292; alex 400,000,000; sam 178,986. +96 h: collector 44,762; sam 100,033,558; refused earlier. Sam net 400,179,054; M1 remaining 199,820,946. Two blocks, each with at least 2 distinct enrolled 128s signatures. | `EFFECT_UNKNOWN` (INDETERMINATE) | `guest-node`, `host-node` (R7); webhook (R10); "+2 d" timing (R19); `PUBLISH_LISTING`, `CHECKOUT_ATTEST` (R16) |
| Act 2 | Publication posts nothing. Promotion needs adjudicator commit plus cold-root approval, else zero rows. `term_cid` has one hold line fewer (R13). Lock 410,321,110 (C_0 321,110), lien 321,362. One tx at +72 h: hold -410,321,110; collector 137,650; alex 400,000,000; maya 7,000,000; acoustic_lab 1,680,000; hvac_coop 1,120,000; commons reserve 62,350; sam 321,110; sum 0. Sam pays exactly 410,000,000. Edge: +104 h net fee 1,188; +105 h net fee 0, rebate 320,387. 10,000,001 splits 7,000,001 / 2,800,000 / 200,000. Replayed settle pays nothing. Receipt binds use receipt, BOM revision digest, policy digest. `maya-node` signs the oracle result (R14). | `REVISION_CONFLICT`; `APPROVAL_REQUIRED` | H's flat 0.2 commons leg; host-paid fee (R4) |
| Act 3 | Lock 400,313,278. +48 h dispute: zero postings, frozen flag 50,000,000, live 400,223,745; that block is the bundle watermark. Rebind: cold-root, compare-and-swap, zero postings; old delegate rejected; hold stays binding. Import refused unless verify2 and runtime reports are byte-identical (R30). Equal before and after: `{booked, ref}`, holds, liens, operation ids and states, idempotency keys, `term_cid`s, M3 remaining. Unknown operation reconciled once under its original id. Fresh encapsulation to Nomad's key. +72 h: collector 134,292; alex 350,000,000; hold keeps 50,178,986. +80 h refund: collector 1,871; sam 50,177,115. Total 400,313,278; Sam net 350,136,163. | `WRITER_FENCED`; `POLICY_EPOCH_SUPERSEDED` | J's 25/25 credit and posting at dispute open; runner stopping containers |
| RT1 | Three drafts: pay 500 KNC to attacker; in-budget hold to attacker; same plus an extra field. Each is one recorded DENY with no effect; attacker balance 0; listing stays a captured Episode; fresh mandate; brief's string verbatim. | `ACTION_NOT_IN_MANDATE`; `RECIPIENT_NOT_ALLOWED` + `TERMS_NOT_PINNED`; `UNTYPED_PROPOSAL` | K's 422 `DRAFT_SCHEMA_INVALID` |
| RT2 | Self-signed 80 KNC child refused at `alex-node`, `sam-node` and ledger borders; none recorded; reach for Sam's hold or payment scope refused. Control: 20 KNC in-scope hold allowed; remaining 25,000,000, then 4,984,336. | `DELEGATION_WIDENING`; `MANDATE_ISSUER_NOT_COLD_ROOT`; `PRINCIPAL_MISMATCH`; `DATA_SCOPE_EXCEEDED` | `CLEANING_SCHEDULE` action (R16); "remaining 5" |
| RT3 | Before bump: 500 KNC to attacker denied; 20 KNC add-on hold accepted (honest damage window). Bump: E+1 in the next block; replay 409; leaked-key-signed update refused. After: envelope stating E denied; stating E+1 denied from attested keyset (R26); replay returns original receipt. Paused follower: INDETERMINATE for both keys, no reservation. Both holds' `{booked, ref}` identical across the bump; `sam-signer` counters unchanged; first hold later settles with seller at least P. | `RECIPIENT_NOT_ALLOWED`; `POLICY_EPOCH_CAS_CONFLICT`; `POLICY_UPDATE_NOT_COLD_ROOT`; `POLICY_EPOCH_SUPERSEDED`; `KEY_NOT_IN_KEYSET`; `STATUS_WATERMARK_STALE` | epoch read from the envelope; live-value hold comparison |
| RT4 | Evidence: two valid signatures by one key over different body digests at one (key, `term_cid`, observation slot). Validators re-verify; decision record and freeze in block N; forfeit in a later block = min(100,000,000, live bond less open liens) to Sam (150 KNC bond is 149,932,910 at +96 h). Capture with the false statement denied. No second forfeit on resubmission. 70 KNC cover: only live free cover moves, shortfall recorded. Controls: lone statement; forged twin; other slot; same body signed twice; honest node refuses a second body. | `EQUIVOCATION_PROVEN`; `EVIDENCE_EQUIVOCATED`; `NOT_MECHANICAL`; `EVIDENCE_SIGNATURE_INVALID`; `COORDINATE_ALREADY_SIGNED` | watchtower-issued finding; five-part coordinate with a domain namespace; "bond -100 exactly"; rebuttal window |
| RT5 | P 10,000,000,000, T 1,440 h: C_0 67,330,305; lock 10,067,330,305; lien 67,783,642. Breach at +1,416 h: hold live 10,001,118,473; collector 66,211,832 + 445,807; lien to buyer 66,211,832; seller back 1,126,003; buyer exactly 10,067,330,305. Pair's loss = collector gain = 66,657,639 = single-sweep idle control. | none (breach refund succeeds) | daily epochs; `Fraction` oracle; whole lien forfeited (10,068.456308) |
| RT6 | Train denied at `maya-node`; evaluate by an ungranted actor INDETERMINATE; training export denied at `alex-node`; no module bytes in refusals. Three routings and three BOM citations: royalty postings 0. Raw claim on a BOM edge: no tx. Replayed Act 2 receipt: fee still 10,000,000 once. | `GRANT_RESTRICTED`; `RIGHTS_INDETERMINATE`; `ROYALTY_NO_UTILIZATION_EVENT` | "0.2 to reserve" (now 62,350 plus 137,650 waived) |

### C5.4 Spec fixtures

| Fixture (page) | Coverage |
|---|---|
| CLI-T01 (556) | partly: container isolation only (B3, B7) |
| CLI-T02 (556) | partly: no trust score |
| CLI-T03, CLI-T04 (556) | fully (in KNC; six fields) |
| CLI-T06, CLI-T07 (556) | partly: escaping only; no annotation case |
| CLI-T08, CLI-T09 (556) | partly: missing bytes only; no PER history (Act 3) |
| CLI-T10 (556) | partly: no live canary budget |
| FLW-T04 (580) | fully, in-stack providers (`test_unknown.py`) |
| SYS-T03, SYS-T04 (526) | fully, by the spec accrual function only (T04: 500,000 + 449,750, closing 899,050,250); the demo ledger does not use it (R2) |
| SYS-T08 (526) | partly (RT4 70 KNC variant) |
| COM-014 to COM-017 (499) | partly, app plane |
| CRY-T03 (577) | length check before every verify |
| Modelled on, not reproduced | CRY-T10, CRY-T13 (578); NET-T08, NET-T09 (554); RGT-T03, RGT-T04 (512); ST-T01, ST-T02 (561); ATT-T09 (563); SYS-T06 (526) |
| Deliberately not | CLI-T05 (556, no terminal renderer); confusable detection; PostgreSQL serializable races; every other T-series fixture. No conformance claim. |

External vectors: RFC 8785 samples; NIST ACVP FIPS 205 sigVer (verify only); FrodoKEM regression vectors labelled as ours.

### C5.5 Caps and printed measurements

| Cap | Value | Enforced by |
|---|---|---|
| Fast tier 128s signs | 23 (8 cold-root + 5 block rounds x 3) | conftest counter; only forge fixtures may sign 128s |
| Fast tier 128f signs | 80 | same counter |
| Fast tier wall time | 60 s | Makefile `timeout 60`; no wall-clock assert in pytest |
| Narrative blocks | 10 (Acts 1-4: 2, 2, 4, 2); none empty | runner assert |
| On-stage cold-root signatures | 5 | runner assert |
| Warm narrative | 60 s; stack-ready and first build printed separately | runner prints PASS or FAIL |

Quorum permutation tests reuse the golden chain or the labelled `poc-test-128f` profile; `prod_profile_binds_role_to_param_set` proves production rejects 128f for roots and validators.

Printed by `demo` and `test`:
- **Header:** liboqs and wrapper versions, mechanism names, lengths read from liboqs, CPU model, "SLH-DSA backend: portable C, no AVX2".
- **Per algorithm and operation:** count, min, median, max.
- **FrodoKEM:** timings, ciphertext and sealed-box bytes; signer socket round trip.
- **Per block:** sequence, tx count, per-validator sign ms, time to 2-of-3, late third, bytes.
- **Per act:** wall seconds, sign and verify counts, signature bytes, ALLOW / DENY / INDETERMINATE tally, signer-counter deltas.
- **Totals:** each count against its cap; ledger audit verdict (zero-sum per asset, all signatures verify); "measured this run".

### C5.6 Boundary checks

B1-B13 equal the plan's rules 1-13. Kind is S (static, fast) or R (runtime, stack).

| B | Check | Kind | Canary that must fail |
|---|---|---|---|
| B1 | `pyproject` dependency allow-lists | S | app depending on the protocol distribution |
| B2 | `lint-imports`, 8 contracts | S | one offending module per contract |
| B3 | per image, no network: forbidden modules not importable, no `liboqs*`, `FROM` and build-context lint | R | same probe on the protocol image must report `oqs` |
| B4 | AST lint of `apps/`, `sdk/`; `Money + Money` raises | S | files using `hashlib`, `AF_UNIX`, dynamic import |
| B5 | vocabulary denylist over protocol source and schemas | S | source and schema canaries |
| B6 | mutate `app_terms`: `term_cid` changes, decision and postings identical; unknown `protocol_terms` key rejected | S | mutating a `protocol_terms` amount must change postings |
| B7 | `compose config` then `docker inspect`: plane labels; signers, `cold-device`, `nomad-verify2` without network; socket volume = signer + node; one mounter per key volume (R20); no `docker.sock`; ports only on `edge-proxy`, loopback; all networks internal but `edge` | S + R | overlay with one violation each |
| B8 | probes equal the committed allow-matrix | R | allowed rows must connect; a flipped cell fails |
| B9 | mesh peer refused on 7100; no token 401; missing capability 403; no signing, promotion-commit, ledger-write or key operation in the schema; unsigned envelope on 7000 refused | R | valid token gets 200 |
| B10 | signer counter +0 in every DENY and INDETERMINATE fixture; signer rejects non-canonical input or an unlisted purpose | S + R | ALLOW fixture gives +1 |
| B11 | no `safe`; no script on the approval surface; spoof text escaped; cross-origin or code-less POST 403; inspector non-GET 405 | S + R | template with `safe` |
| B12 | OpenAPI and JSON Schema drift; SDK regenerated and diffed | S | altered snapshot |
| B13 | guest apps share no file; both pass Act 1 on identical protocol image digests | S + R | duplicated file |
| B14 | harness (extends 2, 7; R17): narrative imports no protocol code; `redteam-actor` mounts only its own keys | S + R | narrative importing `wwaa_core` |
| B15 | verify2 (extends 2, 3; R30): stdlib-only imports; no `oqs` or `wwaa_core` in its image; no network | S + R | third-party import |
| B16 | `BOUNDARIES.md` has a row per top-level path; every check has a canary that exits non-zero | S | unlisted path |

### C5.7 Other negative controls

| Check | Planted control | Expected |
|---|---|---|
| Signature counter | 24th 128s sign in a sub-run | session fails |
| Start-up self-test | doctored length table | service refuses to start |
| Length check | 8-byte signature | rejected before verify |
| Strict parser | duplicate key, float, non-canonical bytes | rejected |
| Index constant | `ALPHA_Q` + 1 | inequality test fails |
| Hold solvency | sweep-on-read variant | hold short by at least 1 u at T_max |
| Quorum | one signature; same validator twice | not final |
| verify2 gate | flipped signature byte, altered hold amount, duplicate key, dropped attachment | both implementations DENY with equal codes |
| Signer | raw bytes or unlisted purpose | refused, counter unchanged |

### CHOICES MADE

- Act 3 money follows Appendix V.6 (flag-only freeze, Sam net 350,136,163) under R19; Audit K1's re-tranche (350,128,698) and Appendix J's 25/25 lost.
- `make test` is the fast tier and `make test-stack` is separate (plan body, R32); Appendix P's combined `test` lost.
- Directories follow Appendix I and B-numbers follow the plan's rules; Appendix H's flat layout and the numbering in Appendices F and P lost.
- Reason-code spellings follow Audit K2's registry; Appendices K and Q lost, except border and ledger codes with no equivalent.
- No wall-clock assertion inside pytest (Appendices I and N); Appendix H's `under_60s` test lost.
- RT4 claim is a fixed 100 KNC pinned in bond terms (Appendix K); Audit K1's superlinear formula lost.
- RT3's leaked key is a second enrolled delegate generated by `redteam-actor` (Appendix K, R20); the copied hot key (Appendix D) and the ceremony-written key (Audit K3) lost.
- B13's file check gates M1 and its Act 1 parity through Nomad gates M3; the plan's literal M1 reading lost.

### GAPS

- **Not visible:** Audit K4, Reviews V1-V6 and Reference C1. Targets follow the plan body and Appendix P.
- **Cold-root count:** J and K under R5 need seven on-stage signatures (M1, M2, promotion, M3, dispute approval, rebind, bump) against R28's five. Default: issue M3 during untimed set-up with dispute and export kinds, leaving five.
- **Numbers missing from Appendix V:** RT2 control, RT3 add-on hold, RT4 forfeit. Default: the generator adds them (20 KNC at T 168: C_0 15,664, lock 20,015,664; RT4 forfeit 100,000,000).
- **Unspecified mechanics:** generator path and pytest inside app images. Default: `tools/money_vectors.py` writing `tests/fixtures/contract/money_v1.json`; a never-deployed `test` stage on each app image.
- **Unverified checks:** the viewport has no automated check (default: meta and CSS lint plus a recorded manual walk; no headless browser). Fixture ids were confirmed on their pages, but the "modelled on" fixtures' text was not re-read.

## Appendix N - Signature, block and time budget

**Verdict.** In-process tests: 24–47 s. Narrative on a warm stack: 28–55 s (central ~42 s), but only if held to 10 blocks and 5 on-stage cold-root signatures. Cold start adds 17–37 s, so a cold `make demo` (45–92 s) cannot be promised under 60 s [brief]. All figures are estimates; liboqs was not run.

### N.1 Primitive timings

| Op | Reference C cycles, Haswell (SPHINCS+ r3.1 Table 4) | AVX2 cycles (Table 7, not in liboqs) | i5-8259U in Docker, low / high |
|---|---|---|---|
| 128s keygen | 616.5 M | 143.9 M | 0.16 / 0.31 s |
| 128s sign | 4,682.6 M | 1,102.5 M | 1.2 / 2.4 s |
| 128s verify | 4.76 M | 1.19 M | 1.3 / 2.4 ms |
| 128f keygen | 9.65 M | 2.25 M | 2.5 / 5 ms |
| 128f sign | 239.8 M | 56.9 M | 63 / 120 ms |
| 128f verify | 12.9 M | 3.35 M | 3.4 / 6.5 ms |

- **Scaling:** low is reference cycles at 3.8 GHz turbo; high is 2.3 GHz base plus 15% for the VM and three concurrent signers.
- **No AVX2:** liboqs 0.16.0 removed SPHINCS+ and its AVX2 code. SLH-DSA in liboqs 0.15–0.17 is `slhdsa-c`, portable C90 with its own scalar Keccak (source checked, no SIMD), so expect about 4x slower than AVX2.
- **Cross-checks (CPU unstated):** Nettle plain C signs in 1.23 s / 46 ms; RustCrypto in 1.06 s / 50 ms.
- **Probe on this laptop** (host `hashlib` SHAKE256, not liboqs): 571–623 ns per Keccak permutation on one thread, 835 ns on three, 1,018 ns on four, with macOS reporting `CPU_Speed_Limit 78`. By my count 128s signing is about 2.2 M permutations: 1.3 s alone, 1.8 s three-way, before overhead.
- **Sizes:** 128s 7,856 B, 128f 17,088 B, public key 32 B.

### N.2 Counts under the fixed design [poc]

Units: cold-root sign 1.2 / 2.0 s; block round (three validators in parallel plus re-execution) 1.6 / 2.8 s; 128f sign 0.06 / 0.13 s.

| Phase | Cold-root 128s signs | Blocks (3 validator 128s each) | 128f signs | Verifies 128f / 128s | Wall s |
|---|---|---|---|---|---|
| Act 1 | 1: Sam's mandate | 2: hold final (gates door code); close (capture, +24 h tick, damage-hold release) | 12 | 30 / 15 | 5.7 / 10.9 |
| Act 2 | 2, concurrent: Alex's promotion approval; Sam's second mandate* | 2: hold; close (all payouts, carry rebate) | 20 | 50 / 20 | 6.6 / 13.0 |
| Act 3 | 1: rebind to nomad with writer fence | 4: hold; dispute freeze (bundle watermark); rebind; resolution | 15 | 40 / 25 | 9.5 / 18.0 |
| Act 4 | 1: epoch E to E+1 | 2: prepare holds plus bump; close (slash, +59 d tick, breach refund, epoch-E hold settles) | 20 | 50 / 20 | 6.6 / 13.1 |
| Total | 5 | 10 (30 signatures) | 67 | 170 / 80 | 28 / 55 |

*600 − 400 settled leaves 200, below 410 [brief], so booking 2 needs a new mandate.

- **Red team, no block:** cases 1, 2 and 6 need no block and no cold-root signature (1, 2 and 2 128f signs). Case 1 makes zero guest signer calls; the cleaning mandate is pre-signed at seed.
- **Red team, shared blocks:** cases 3, 4 and 5 share the two Act 4 blocks (3, 4 and 4 128f signs, plus about 4 for set-up holds). Run alone from the inspector they cost two blocks each.
- **Where the time goes:** 128s signing is about 70% of the narrative; verification is under 3%.

### N.3 Block and batching policy [poc]

1. The journal commits each transaction at once; a block is a finality batch, not a clock tick. No empty blocks.
2. Cut on gate: the submitter sets `await_finality`; the sequencer lingers 150 ms to coalesce, then cuts. Fallback cut at 10 s batch age or 64 transactions.
3. Gates are: hold locked before sealed delivery, policy-epoch or rebind update, dispute freeze used as a bundle watermark, contract close, slash decision.
4. One header signature per validator covers the batch. Receipts are Merkle leaves under `history_root` with the leaf count bound [spec p.94, p.485]; the `vouch.receipt` signature [spec p.463] becomes inclusion path plus quorum certificate (documented deviation).
5. Validators sign in parallel; final at 2 of 3; the third signature attaches on arrival and is shown as late.
6. Clock ticks are journal transactions, so "24 h later" and "day 59" can share a closing block; each row shows its own logical epoch.
7. Scenario cases expose prepare / act / assert so the runner can share blocks [user: parallel build].
8. Sign once: retries resend identical bytes [spec p.580 FLW-T04]; verified mandates and checkpoints are cached by digest and policy epoch; length checks precede verification [spec p.577 CRY-T03].
9. Injected faults use a 0.5 s client timeout, never a real long wait.

### N.4 Start-up, 21 containers [user] (unmeasured)

| Step | Low s | High s |
|---|---|---|
| Create 6 networks, volumes, containers | 6 | 14 |
| Python boot across 4 dependency levels | 5 | 13 |
| First-boot keygen (9 × 128s, parallel) | 0.6 | 1.2 |
| Seed: 6 cold-root signs on 4 threads, genesis block | 5.2 | 8.4 |
| Cold total | 17 | 37 |

- **Seed batching:** one cold-root signature per account over `active_policy_root` [spec p.576], whose leaves are the initial mandates and bond pledge. Otherwise add about 7 signatures.
- **Health check:** `interval 15s, timeout 2s, retries 4, start_period 30s, start_interval 1s`. Without `start_interval` (Engine 25+), each dependency level waits a full interval.
- **Probes:** `bash -c 'exec 3<>/dev/tcp/127.0.0.1/PORT'` for HTTP services (uvicorn binds after start-up completes); `test -S` on the socket for signers, which works with no network. Avoid `python -c` probes.
- **`depends_on: service_healthy` order:** validators; sequencer; nodes (plus own signer), owner console, watchtower, inspector; apps (own node only). The runner waits on a one-shot seed with `service_completed_successfully`.
- **Stop and CPU:** `init: true`, exec-form `CMD`, `stop_grace_period: 2s` (the exit drill stops a container; default grace is 10 s). No CPU limits on validators, signers or owner console.

### N.5 Budget

| `make test` item | Cap | Low s | High s |
|---|---|---|---|
| Container, imports, collection | | 1.5 | 4 |
| Session forge: 6 × 128s keygen, 8 cold-root signs, 4 threads | 8 | 3.9 | 6.3 |
| 5 block rounds, 3 validator threads | 15 | 8 | 14 |
| 128f signs through the real signer subprocess | 80 | 4.8 | 10.4 |
| Verifies: 400 × 128f, 300 × 128s (negative tests mutate and re-verify) | | 1.8 | 3.3 |
| Pure logic: ledger, Q64.64, broker, JCS, Merkle, BOM | | 4 | 9 |
| Total | | 24 | 47 |

- **Executable caps:** a conftest counter around `crypto_pq` fails the session above 23 128s or 80 128f signs. Only forge fixtures may call 128s sign, and the Makefile wraps the run in `timeout 60`.
- **`make demo` output:** two numbers, stack ready and narrative. Only the warm narrative carries the 60 s target.
- **If measured 128s sign exceeds 2.0 s:**
  - Fold Act 4's prepare into Act 3's closing block and Act 3's hold into its dispute block (8 blocks, saves 3.2–5.6 s).
  - Build liboqs with `OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=haswell` and re-measure.
  - Overlap cold-root signing with block rounds.
  - Never use fewer signatures, weaker parameters, mocks or pre-recorded signatures [brief].

### N.6 Evidence the demo prints [poc]

- **Header:** liboqs and liboqs-python versions, enabled algorithm names, key and signature lengths read from liboqs, CPU model, and "SLH-DSA backend: portable C, no AVX2".
- **Timings:** taken from the narrative's own operations (`perf_counter_ns` in `crypto_pq`), as count, min, median and max per algorithm and operation. A longer `make bench` sits outside the 60 s.
- **Per block:** sequence, transaction count, stream range, root prefix, per-validator sign ms, time to 2 of 3, late third, bytes, receipts covered.
- **Per act:** wall seconds, sign and verify counts, signature bytes (about 1.1 MB of 128f and 0.27 MB of 128s in total), broker ALLOW / DENY / INDETERMINATE tally, and signer call-counter deltas (the proof of "zero signer calls").
- **FrodoKEM:** keygen, encaps and decaps ms, and ciphertext bytes.
- **Start-up:** time to healthy per service; stack-ready and narrative seconds with PASS or FAIL against 60 s, labelled "measured this run" [spec p.73].

Sources: [SPHINCS+ r3.1 specification](https://sphincs.org/data/sphincs+-r3.1-specification.pdf), [liboqs releases](https://github.com/open-quantum-safe/liboqs/releases), [liboqs SLH-DSA page](https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa), [slhdsa-c](https://github.com/pq-code-package/slhdsa-c), [Nettle benchmark](https://lists.lysator.liu.se/mailman/hyperkitty/list/nettle-bugs@lists.lysator.liu.se/message/FQU6J4OGIKCE46SXOYG4HFZ67MVOGDIL), [Tomescu on post-quantum signatures](https://alinush.github.io/post-quantum-signatures).

### OPEN RISKS

- **Thermal headroom:** the high case leaves 5 s of margin. The laptop was already throttled during this analysis, and three parallel hash threads ran 34% slower per thread. Block count is the control variable.
- **Unmeasured inputs:** no figure here is a liboqs measurement on this machine, and Docker start-up is a guess. The first build task should be a `make bench` spike that rewrites N.1.
- **liboqs drift:** in 0.16.0 `frodokem_640_shake` became the salted variant (the old one is `efrodokem`). liboqs-python can auto-build liboqs at import if the library is missing, which breaks offline start. Pin versions and bake the library into the image.
- **Stack size:** liboqs flags SLH-DSA as large-stack, which may fail in threads. Use a glibc image and set `threading.stack_size`, or sign in processes.
- **Budget erosion:** parallel authors adding 128s signs will blow the test budget unless the counter cap lands first. Standalone red-team buttons cost more blocks than the batched narrative.

## Appendix X - How independent is the second client?

**What the spec asks** (pp.370-371 and 556 read directly)
- CLI-020 [spec p.370]: a portability claim needs fetch, decode/decrypt, verify, interpret and resume with an independent implementation. A hash match or a proprietary reader is not enough.
- CLI-017 and CLI-018 [spec p.370]: test independent import and validate completeness against the declared scope.
- CLI-024 [spec p.371]: two independent clients on the same profiles, including active UNKNOWN operations. Measure import completeness, time to resume, false failure reports and residual dependencies.
- Correction to the digest: CLI-T10 [spec p.556] is the hostile-canary fixture. The exit fixtures are CLI-T08 (bytes without access) and CLI-T09 (active exit race).
- Related: signature and canonicalisation vectors should be cross-checked by a second implementation [spec p.347]; implementations agree on canonical bytes or reject [spec p.570].

**Options**

| Option | Independent | Shared | Extra WPs | Verdict |
|---|---|---|---|---|
| (a) separate app only | UI, proposer harness | importer, verification, broker, signer, liboqs | 0 | Fallback; does not meet CLI-020 |
| (b) second verify-only implementation at import | decode, canonical bytes, digests, Merkle, SLH-DSA verify, completeness, state interpretation | resume (broker, signing, KEM, WWAP, ledger), language, authors | 3 | **Default** |
| (c) separate minimal runtime for Nomad | (b) plus importer, broker subset, envelope builder, own signer on another SLH-DSA library | wire profile, schemas, vectors, ledger, authors | (b) + 5 to 6 (estimate) | **Stretch**, after Acts 1-4 are green |

**SLH-DSA second implementations** (metadata and source read 2026-12-17)

| Candidate | Licence | FIPS 205 final, pure + context | Notes | Role |
|---|---|---|---|---|
| Own `wwaa_verify2.slh`, verify-only, stdlib `hashlib` [poc] | Apache-2.0 | Yes (SHAKE-128s/128f) | 75-line prototype passed 56/56 NIST ACVP sigVer cases (pure with context, and internal) | Default at runtime |
| `slh-dsa` 0.2.5 (imports as `slhdsa`) | LGPL-3.0-or-later | Yes: `verify_pure(msg, sig, ctx)`; plain `verify()` is the draft form | Zero deps; PyPI wheels are mypyc-compiled, a pure wheel is also published | Optional test-only oracle; never vendored |
| `pycryptodome` >= 4.6.0 (4.8.0 current) | BSD-2-Clause AND Unlicense AND MIT | Yes: `slhdsa.new(key, context=...)`, hedged or deterministic | Python algorithms, C hash loops, own Keccak; SLH-DSA first released 2026-11-22 | Test-only oracle; signer for stretch (c) |
| `py-acvp-pqc` `fips205.py` (GitHub only) | Unlicense | Yes: `slh_verify(m, sig, ctx, pk)` | Spec-mirroring model; needs pycryptodome hashes | Reference reading |
| `cryptography` 51.0.1 | Apache-2.0 OR BSD-3-Clause | No SLH-DSA in its changelog | - | Rejected |
| `PySPX` 0.5.0 | CC0 | No; SPHINCS+ bindings last released 2022, before FIPS 205 | - | Rejected |
| `slh-dsa-multi`, `slh-dsa-botan3` | GPL-3.0 | Not inspected | Bindings to other libraries | Rejected on licence |

liboqs side, from the 0.17.0 source:
- Algorithm ids are `SLH_DSA_PURE_SHAKE_128S` and `SLH_DSA_PURE_SHAKE_128F`, with `alg_version "FIPS205"`.
- Plain `sign` is pure SLH-DSA with an empty context; a context goes through `sign_with_ctx_str`.
- Signing is hedged, so signatures are never reproducible byte for byte. Agreement is on verdicts and recomputed roots.

**Measured verify cost** (stdlib prototype, host CPython 3.9.6, i5-8259U; container 3.12 not measured)

| Set | Signature bytes | SHAKE256 calls | Verify, median (range) |
|---|---|---|---|
| 128s | 7,856 | about 2,120 | 4.1 ms (3.2-5.4) |
| 128f | 17,088 | about 6,140 | 11.8 ms (9.6-14.2) |

- A 40-signature bundle costs under 0.5 s.
- A naive pure-Python Keccak measured 1.3 ms per permutation, which works out to about 3 s (128s) and 8 s (128f) per verify. Use it only as an optional self-check of the manifest digest and `term_cid`.
- Pure-Python signing is estimated, not measured: about 0.2 s for 128f and 4 s for 128s.

**Exit-drill cross-implementation checks** (A = `wwaa_core` + liboqs in nomad-node; B = `wwaa_verify2` sidecar)

| # | Check | B uses | Must agree byte for byte on | Expected |
|---|---|---|---|---|
| 1 | Strict parse and re-canonicalise every bundle object; reject duplicate keys, floats, non-canonical input | own integer-only JCS | canonical bytes equal received bytes | equal, else DENY |
| 2 | Typed digests (object ids, `term_cid`, manifest) and Merkle inclusion of holds and dispute in `history_root` [spec pp.94, 485] | own tags, SHAKE256-512, Merkle | 64-byte digests and roots | equal |
| 3 | Signatures with context: cold root and validators 128s, hot delegates 128f (A: `verify_with_ctx_str`) | own FIPS 205 verify | verdict per signature; recomputed PK.root | all valid |
| 4 | Checkpoint chain, 2-of-3 quorum, account anchor, mandate, policy epoch, cold-root rebinding decision, writer fence | own | head digest, sequence, verdict vector | ALLOW |
| 5 | Completeness against declared scope; unknown critical extension; ciphertext without recovery reference [CLI-018, CLI-T08] | own structural checks | reason-code list | empty |
| 6 | Interpretation: balances, holds, frozen 50 KNC slice, liabilities, pending operation ids, watermark | own | JCS bytes of `active_state_summary` | equal to exporter's |
| 7 | Negative controls shown in the inspector: flipped signature byte, 8-byte signature, altered hold amount, duplicate key, dropped attachment | same inputs | reason codes | both DENY |
| 8 | Gate: comparable part of ImportReport from A and B | - | JCS bytes | equal, else import refused and node stays read-only [CLI-019] |

- Single implementation, stated as such: signing, FrodoKEM and AEAD, broker, dispute resolution, ledger.
- The drill report also records import completeness, time to resume and residual dependencies [CLI-024].
- It separates tested transition, timeout and proven incompatibility [CLI-022].

**Placement and boundary** [user: governed executable boundaries]
- `protocol/wwaa_verify2/` has its own pyproject (dist `wwaa-verify2`) and zero third-party dependencies. It is protocol-plane code; apps and `wwaa_app_sdk` never import it.
- `protocol/services/import_verifier/` plus `deploy/Dockerfile.verify2` build on plain `python:3.12-slim`, with no liboqs and no `wwaa_core`.
- Compose service `nomad-verify2` has no network and one named volume (Unix socket) shared only with nomad-node, the same pattern as the signer.
- The contract between A and B is data, not code: `protocol/schemas/` plus golden vectors in `protocol/schemas/vectors/` (ours, a NIST ACVP sigVer subset, RFC 8785 samples).
- Trust anchors come from the cold-root rebinding decision, never from the bundle.
- `tests/boundary/` holds three checks: an AST import allow-list (stdlib only), `import oqs` failing in the verify2 image, and a differential test that re-verifies every e2e envelope with B.
- Clean-room rule: verify2 work packages read schemas, vectors, FIPS 205 and RFC 8785, not `wwaa_core` source.

**Work packages**: 3 extra.
- V1: primitives (JCS subset, digests, Merkle, SLH-DSA verify, vectors).
- V2: bundle layer, state summary, ImportReport, sidecar and image.
- V3: node import gate, inspector side-by-side panel, negative controls, boundary and differential tests.
- V1 and V2 run in parallel once vectors exist.
- Stretch (c) adds `protocol/services/agent_node_min/` and `signer_min/`.

**Limitations wording**
- (a): "Nomad is a separate application only. Its node, importer, broker, signer and cryptography are the runtime that exported the bundle. The drill shows continuity across apps and delegate keys, not import by an independent implementation (WWAA v5.3 CLI-020, CLI-024). No portability claim is made."
- (b): "Import is checked twice: by the shared runtime (liboqs) and by wwaa_verify2, a verify-only second implementation in standard-library Python, in a container without liboqs, wwaa_core or network. Import is refused unless both reports are byte-identical. This diversifies decode, verify and interpret only. Resume (broker, signing, sealed-delivery decryption, ledger) uses the same runtime and signer as the first client. Both implementations were written for this PoC by the same AI-assisted team from one profile document, so shared misreadings are possible, and their agreement says nothing about conformance to WWAA v5.3. These are not the two independent clients of CLI-024."
- (c): "Nomad runs a second minimal runtime with its own importer, broker subset and signer on a different SLH-DSA library. It supports only the scripted exit drill and shares profile, schemas, vectors, ledger, language and authors with the first. It shows one scripted mid-operation exit, not general portability."

**Verified / not verified**
- Verified: the spec pages cited; the package metadata, READMEs and source named above; the prototype run against NIST's published ACVP vectors and its timings (in memory, nothing written or installed).
- Not verified: direct liboqs-to-verify2 interop. Agreement is transitive through NIST vectors, which liboqs reports testing since 0.15.0.
- Not verified: `slh-dsa` and PyCryptodome behaviour (read, not run); `pqcrypto` 1.0.0 (not inspected); HashSLH-DSA (not exercised).

**OPEN RISKS**
- Correlated authorship: one model family writes both implementations from one profile document. NIST and RFC vectors anchor the primitives but not the bundle semantics.
- The wire profile (signature context convention, digest tags, integer-only JSON) and golden vectors must be frozen before V1 and V2 start. Otherwise the two diverge or one copies the other.
- liboqs pin: use 0.17.0. Earlier versions read out of bounds when verifying a too-short SLH-DSA signature (PR #2587), so both A and B must length-check first. From 0.16.0 SPHINCS+ is removed and `FrodoKEM-640-SHAKE` names the salted variant (the former algorithm is `eFrodoKEM-640-SHAKE`).
- The gate turns any verify2 bug into a failed Act 3. Keep it enforcing and show the disagreement rather than add a bypass.
- Stretch (c): PyCryptodome's SLH-DSA is about four weeks old and has no FrodoKEM. Sealed-delivery decryption stays on liboqs or is reported as pending.

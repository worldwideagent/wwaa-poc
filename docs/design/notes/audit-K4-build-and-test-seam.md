## Audit K4 - Build and test seam

All of A-N, P, Q, X, S, T, U and the checklist were visible at the final look (V only skimmed). R8 is confirmed by Review T rows 5-6 and P.6; H.1, F.3 and M.5 still say shared `edge` and must name the `ui-*` networks. Untagged rulings are where rulings, brief and spec are silent; I chose for crisp interfaces [user 5]. No timing below is measured.

### 1. Contradictions

| ID | Where | Contradiction | Ruling | Change |
|---|---|---|---|---|
| K4-01 | H.2-H.4; I rules; K.0 | Tests by topic vs `tests/<plane>/<ID>/`; one `test_act4.py` vs `tests/e2e/redteam/` | Topic layout; `OWNERS.yaml` maps test paths and `make wp` reads it; one `redteam/test_rtN.py` per attack | I rules, H.4 |
| K4-02 | H.3; I; F.1; A.7; P.7 | Boundary tests flat vs `static/` + `runtime/`; `test_openapi.py` vs `test_openapi_drift.py`; "B1" is an F layer, a P check and an I package | `tests/boundary/{static,stack}/` with H's file names; F's B1-B9 are the check ids, P's offline start is B10; I's packages become BS, BK | H.3, A.7, P.7, I |
| K4-03 | H.1; F.7 | `-m static` is not a registered marker | Only `stack` splits tiers; static boundary is `-m "boundary and not stack"`; strict markers; add `timing` | F.7 |
| K4-04 | P.7; H.1; F.7 | `make test` runs both tiers vs tier 1 only | Tier 1 only; tier 2 is `test-stack` [brief] | P.7 |
| K4-05 | F.7; I gates; P.7 | `boundaries-static` vs `test-boundary-static`; `base`, `setup`, `build`; `smoke`, `bench` | Section 4; the brief's `setup test demo web` are the public names [R1] | I gates, P.7 |
| K4-06 | Docker report §6 (0); U-04 (5); H.1 (14); T-12 (15); N.5 (23) | 128s signatures in the fast tier | 14 = 8 cold-root + 3 blocks x 2; one constant; only session forge fixtures sign; in-process acts use labelled `poc-test-128f` [R9]. Sequential worst case is 14 x 2.0 + 28.6 = 56.6 s, so forge in 3 processes (about 40 s). G0 may lower it to 10, never raise it. 128f cap 80. U's validator-128f fallback is overruled [R9] | N.5, U-04, T-12, report §6 |
| K4-07 | I risks; C-3; H.1; N.5; T-11 | Demo's 60 s with or without start-up | Without: narrative on a healthy stack; `make demo` runs `up` if needed and prints both; cold run (45-92 s) declared unpromised (question 1) | I risks, C-3 |
| K4-08 | I risks; H.1; H.4; N.5 | No wall-clock assertions vs `under_60s`, session limit, host `timeout` (absent on macOS) | make enforces limits (bash `SECONDS`; `timeout` in-container); `timing` tests skipped under `make wp` | H.1, H.4, N.5 |
| K4-09 | J; N.2; T-12 | Demo: 7 blocks + 6 cold-root signs for Acts 1-3 vs 10 + 5 overall vs 12 blocks | R5 adds mandate 3 and the dispute approval: 7 signs, so N's 28-55 s becomes 30-59 s; cap 10 blocks, asserted in `test_demo.py`; fold to 8 if G0 p50 exceeds 1.5 s | N.2, J |
| K4-10 | F.7; I 0A; H.1; D.2 | Joint `CODEOWNERS` vs disjoint `OWNERS.yaml`; golden chain in 0A's conftest needs P1, P7; committed "test keyring" vs no keys in repo; auto-discovery vs import name `wwaa_services` | `OWNERS.yaml` only (`CODEOWNERS` generated); root conftest holds markers, clock, cap; fixtures in P1's and P7's conftest; keys per session; explicit `package-dir` | F.7, I 0A, H.1 |
| K4-11 | I; P.2; S-16; S-18; K.0 | Two `wwaa/` base images vs P's `wwaa-poc/` set; compose one file vs three; app tests in shared vs app image; runner carries `wwaa_core` | P's images, one `deploy/compose.yaml`; 0A keeps `oqs-build`, `protocol-base`, `app-base`; `test-apps` reruns in `app-base`; runner SDK-only, only `redteam-actors` has `wwaa_core` [user 3] | I, P.2, K.0, H.1 |
| K4-12 | X; I wave 5; P.5; T-10; F.4; D.2 | X's V1-V3 clash with reviewers V1-V6; one `keygen` mounting every key vs per-holder | VF1, VF2 (V3's scope to N1c, N4, BK); holders self-generate, `bootstrap` builds genesis from public keys [user 3] | X, P.5, D.2 |
| K4-13 | A.7, F.5; T, P.2; Q.7, H.1 | `local_agent_api` vs `local-agent-api` snapshot; liboqs 0.16.x vs 0.17.0; 500 signed fuzz drafts vs caps | A's spelling; 0.17.0 by commit (verify fix); 500 through the pure broker, signer check on 10 | F.5, T, Q.7 |

### 2. Required but unowned

| Item (source) | Owner |
|---|---|
| `crypto_pq/secret.py`, `sealed.py` (F C8, R6) | P1, as a package |
| `kem.sock`, `adjudicator.sock`, in-place key `init` (D.3) | P8 |
| `schemas/vectors/` (ACVP sigVer subset, JCS, Merkle), reason-code registry, demo-hook ports (H, B, X, K, Q) | 0B |
| `reconciliation/register.yaml` per E, corrected by R2-R5 | 0B; X1 renders |
| htmx copies with checksum, `NOTICE`, lock files, `tools/register_check.py` | 0A |
| `.importlinter`, `BOUNDARIES.md`, `canaries/`, `vocab_lint.py` (F) | BS |
| Edge proxy, `vol-init`, topology smoke (R8, P, T) | new 0D |
| `bootstrap` one-shot (D.2, T-10) | new N5 |
| Cold-device process, cold-root `init` (D.8) | N3 |
| Scenario-runner service, seed, `effects_snapshot`, `test_demo.py`, `scripts/run_demo.py` (G.5, K.0, C-15) | H1 |
| `redteam-actors` (K); proposer harness (Q) | E3, E4; A2 |
| `wwaa_verify2`, `import_verifier` (X) | new VF1, VF2 |
| Root `ARCHITECTURE.md`, `SECURITY.md`, `LIMITATIONS_AND_RECONCILIATION.md` (brief) | X1 |
| `test_unknown.py`, `test_client_parity.py`, `test_injection_catalogue.py` | E1, E2, E3 |

### 3. Corrected waves

| Wave | Id | Owns | Needs |
|---|---|---|---|
| 0 | 0A | root files, every `pyproject.toml`, `Makefile`, `tools/`, `deploy/base/`, `tests/conftest.py`, htmx | - |
| 0 | 0B | I's list, `schemas/vectors/`, `core/errors.py`, register, manifest with new services | 0A image |
| 0 | 0D | `deploy/edge/`, `deploy/smoke/` | 0A |
| 0 | 0R | read-only walk; tag `w0-frozen` | 0B, 0D |
| 1 | P1 | `core/crypto_pq/`, `tests/protocol/crypto/`, `tests/protocol/conftest.py` | 0B |
| 1 | P2-P4 | as I, with their `tests/protocol/` files | 0B |
| 1 | S1 | `sdk/` less 0B files, `tests/sdk/` | 0B |
| 1 | D1 | rest of `deploy/` | 0D |
| 1 | BS | `.importlinter`, `BOUNDARIES.md`, `tests/boundary/{static,canaries}/` | OWNERS |
| 1 | VF1 | `protocol/wwaa_verify2/` primitives, `tests/verify2/` | vectors only |
| 2 | P5-P8 | as I; P7 adds `tests/protocol/ledger/conftest.py` | P1-P4 |
| 2 | A1-A4 | `apps/<x>/`, `tests/apps/<x>/` | S1 |
| 2 | VF2 | `wwaa_verify2/bundle/`, `svc/import_verifier/` | VF1 |
| 3 | N1a-c, N2-N4 | as I | P4-P8 |
| 3 | N5 | `svc/bootstrap/` | P1, P7 |
| 3 | H1 | `scenarios/{common,runner,seed}/`, `tests/e2e/{conftest,test_demo}.py`, `scripts/` | S1 |
| 4 | E1, E2 | `scenarios/narrative/`, act files in `tests/e2e/` | H1 |
| 4 | E3, E4 | `scenarios/redteam/rt1-3`, `rt4-6`, their `test_rtN.py` | H1 |
| 4 | BK | `tests/boundary/stack/` | stack |
| 4 | X1 | root documents, `docs/` | handbacks |
| 5 | V1-V6 | read-only review | G4 |

### 4. Make targets

- `help`: default, lists targets.
- `setup`: the only networked step: `base`, `build`, `smoke`, `bench`.
- `base` / `build`: base stages / runtime images (offline).
- `smoke`: asserts liboqs names, sizes, round trip, vectors.
- `bench`: prints signature and KEM timings, outside the 60 s.
- `topology-smoke`: socket volume, peer uid, no egress, edge proxy, one-shots.
- `contracts-check`: regenerates schemas, byte-compares, checks `VERSIONS.lock`.
- `schemas-update`: sole snapshot writer, integrator only.
- `wp WP=<ID>`: one package's tests, ruff, ownership check, no network.
- `test-protocol`, `test-sdk`, `test-apps`, `test-verify2`: one plane in its base image; `K=` filters (my addition).
- `boundaries-static` / `boundaries-stack` / `boundaries`: B1-B3, B7-B9 / B4-B6, B10 / both.
- `test`: `boundaries-static`, then `pytest -m "not stack"`, one networkless container, timed.
- `up` / `down`: healthy stack, no build or pull / stop, volumes kept.
- `web`: `up`, prints the five URLs.
- `demo`: `up` if needed, Acts 1-4, prints stack-ready and narrative seconds.
- `test-stack`: `up`, `boundaries-stack`, `pytest -m stack`.
- `audit`: zero sum per asset, every signature re-verified.
- `docs-check`: claim lint; register rows resolve to passing tests.
- `logs` / `clean`: tail / `down -v` after confirmation.

### 5. Gates

| Gate | Proves | Command |
|---|---|---|
| G0 | liboqs, vectors, contracts, Docker assumptions; fixes the 128s cap | `make base smoke bench contracts-check topology-smoke` |
| G1 | leaves, SDK, verify2 | `make test-protocol test-sdk test-verify2 boundaries-static`; `docker compose -f deploy/compose.yaml config -q` |
| G2 | signed objects; apps without protocol code | `make test-protocol test-apps boundaries-static` |
| G3 | one real booking | `make build up`; `make test-stack K=booking_clears` |
| G4 | user 1, 3 | `make boundaries` |
| G4 | user 2 | `make test-apps K=test_ui`; reviewer V5 at 375 x 812 via `make web` (manual) |
| G4 | user 4 | `make test-protocol K=test_bom`; `make test-stack K=instant_checkout_one_block` |
| G4 | user 5 | `make wp WP=<ID>` for every id |
| G4 | 60 s, integrity, honesty | `make test`; `make demo` three warm runs; `make audit docs-check` |

### OPEN QUESTIONS

1. Is "under 60 s once the stack is healthy" acceptable for `make demo`, since a cold start cannot be promised?
2. May fast-tier acts use the labelled `poc-test-128f` profile, with real 128s only in forge fixtures and tier 2?
3. Exit drill: host-side `docker compose stop` between two runner phases (J, S-06), or fenced-node self-exit so the inspector button works alone?
4. Is Appendix X option (b), two work packages and one container, in scope, or is fallback (a) enough?
5. Does K.4's reissued mandate stay on stage (eighth cold-root signature, 61 s worst case)?

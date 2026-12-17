## Appendix I - Parallel build plan: work packages for many agents

Shorthand: `core/` = `protocol/wwaa_core/`, `led/` = `protocol/wwaa_ledger/`, `svc/` = `protocol/services/`.

**Rules for every work package (WP)** [poc]
- **Worktrees, not a shared tree.** Each WP is branch `wp/<ID>` in its own git worktree cut from the last gate tag. In a shared tree, half-written files break other agents' imports and one `git add -A` sweeps up everyone's work. Disjoint paths merge without conflicts; `tools/check_ownership.py` (diff against `OWNERS.yaml`) enforces them.
- **Done-check:** `make wp WP=<ID>` runs `pytest tests/<plane>/<ID>`, `ruff` and the ownership check inside `docker run --rm --network none`. Protocol WPs use `wwaa/protocol-base`; SDK and app WPs use `wwaa/app-base` (no liboqs, no wwaa_core), so a protocol import fails at unit-test time [user].
- **Every WP delivers** unit tests in `tests/<plane>/<ID>/` and limitation bullets in its handback. No crypto mocks [brief]; app tests may use the SDK's `StubNode`.
- **Must not touch** anything outside "Owns"; frozen Wave 0 paths change only through the integrator.

**Wave 0 - Foundation** (0A commits the skeleton, then 0A and 0B in parallel, then 0R)

| ID | Owns | Delivers |
|---|---|---|
| 0A | LICENSE, all `pyproject.toml` (written once, package auto-discovery), `Makefile` (`-include mk/*.mk`; a WP adds only `mk/<ID>.mk`), `tools/`, `deploy/base/`, empty `__init__.py`, `tests/conftest.py`, `tests/fixtures/` | `git init`; two base images holding every dependency; `tools/oqs_smoke.py` probing liboqs mechanism names and timing sign, verify, encaps; test keyring. Check: `make base smoke` |
| 0B | `core/{errors,dst,canonical}.py`, `core/types/`, `protocol/schemas/`, `svc/isolated_signer/protocol.py`, `led/txtypes.py`, `svc/agent_node/ports.py`, `sdk/wwaa_app_sdk/{models,api}.py`, `deploy/services.manifest.yaml`, `OWNERS.yaml` | Wire models [spec p.555]; error codes [spec p.470]; tag registry [spec p.441]; JCS, SHAKE256, Merkle hashing with golden vectors [spec pp.94, 570]; OpenAPI for Local Agent, webhook, owner, inspect and mesh APIs; service manifest. Check: `make contracts-check` |
| 0R | read-only | Walks Acts 1-4 using only frozen interfaces; 0B fixes gaps; tag `w0-frozen` |

`canonical` moves into Wave 0 because canonical bytes are the contract [spec p.570]. `core/types/`, `core/dst.py` and `agent_node/ports.py` are additions to the fixed module list [poc].

**Waves 1-4** (Owns excludes the 0B files above)

| Wave (agents) | ID | Owns | Consumes | Delivers |
|---|---|---|---|---|
| W1 Leaves (6) | P1 | `core/crypto_pq.py` | canonical, dst | SLH-DSA 128s/128f, FrodoKEM sealing [brief] |
| | P2 | `core/{demurrage_q64,vouch}.py` | types | Q64.64 extension [brief]; carry accrual [spec p.159]; 70/28/2 rounding [spec p.127] |
| | P3 | `led/journal.py`, `led/sql/` | txtypes | double-entry, operation key, outbox [spec p.465] |
| | P4 | `core/{spine,spine_bom}.py` | types | five classes, compare-and-set promotion [spec pp.85-90]; BOM revisions [spec p.224] [user] |
| | S1 | `sdk/wwaa_app_sdk/` | Local Agent API | typed client, webhook router, `StubNode` |
| | D1 | `deploy/` except `base/` | manifest | Dockerfiles, compose (sole owner), networks |
| W2 Signed objects, apps (9) | P5 | `core/{mandates,broker}.py` | P1, P2 | CLI-T01 to T04 [spec p.556] |
| | P6 | `core/{wwap,bundle}.py` | P1, P4 | envelopes, term_cid, bundle |
| | P7 | `led/{merkle,checkpoint,quorum,watchtower}.py` | P1, P3 | 2-of-3 blocks, equivocation [spec pp.104, 464] |
| | P8 | `svc/isolated_signer/` | P1, signer protocol | daemon with independent stateless checks |
| | A1-A4 | `apps/{openstay_host,wwaaa_client,nomad_client,turnover_oracle}/`, one agent each | S1 only | mobile htmx UIs [user]; proposer (A2); A3 may not read `wwaaa_client/` (CLI-024) [spec p.371] |
| | B1 | `tests/boundary/static/` | OWNERS | forbidden-import lint |
| W3 Services (7) | N1a-c | `svc/agent_node/{api,border,runtime}/`; N1c also `__main__.py` | P4-P6, P8, ports | Local Agent API; WWAP border; operation state machine |
| | N2 | `svc/ledger_node/` | P3, P7 | sequencer, validator, watchtower |
| | N3 | `svc/owner_console/` | P1, P5, owner API | approval surface, cold root |
| | N4 | `svc/inspector/` | inspect API | read-only UI |
| | H1 | `scenarios/common/`, `tests/e2e/conftest.py` | SDK, owner API | actor driver, `make demo` |
| W4 Scenarios (6) | E1-E4 | `scenarios/{acts_1_2,act_3,redteam_1_3,redteam_4_6}/`, matching `tests/e2e/` | public interfaces | four acts, six attacks [brief] |
| | B2 | `tests/boundary/runtime/` | running stack | image contents, networks, broker-versus-signer differential |
| | X1 | `README.md`, `docs/` | handbacks | five documents [spec p.73] |

The application lane (S1, then A1-A4) needs nothing from the protocol lane and runs as a second workflow.

**Gates** (one integrator agent, never a WP author; a wave starts only from a green tag)

| Gate | Integrator runs |
|---|---|
| G0 | `make base smoke contracts-check`; if 128s signing time breaks the budget, batch more postings per block, never swap the algorithm |
| G1 | `make test-protocol test-sdk`; `docker compose config -q` |
| G2 | `make test-protocol test-apps test-boundary-static` |
| G3 | `make up`, then one real booking end to end |
| G4 | `make test` and `make demo`, timed |

A red test inside an owned path returns to that WP's agent with the log. On a cross-WP mismatch the integrator rules against the frozen contract or amends it, then re-tags.

**W5 Verification** (6 read-only reviewers; fixes return to owning WPs)
- V1 protocol plane against cited pages. V2 application plane.
- V3 boundary audit: import graph, `pip list` in app images, `docker network inspect`, proposer and keys in separate processes [spec p.366].
- V4 timing: `make test` and `make demo`, three runs each, under 60 s [brief].
- V5 mobile viewport 375x812 on every UI port: no horizontal scroll, no external requests [user].
- V6 honesty audit of claims and limitations [spec p.460].

**Estimate.** 37 WP and reviewer runs (3+6+9+7+6+6), 5 integrator runs and roughly 8-12 fix re-spawns: about 50-55 agent runs, peak 9 concurrent. Critical path: 0B, P1, P5/P6, N1, G3, E1, G4. Slack: apps, D1, N4, docs.

Citations re-read in the PDF: pp.366, 371, 460, 555, 556, 570. The rest come from the findings digest.

**OPEN RISKS**
- A contract defect found after the freeze stalls a wave; 0R reduces this but does not remove it.
- liboqs mechanism names and 128s signing time on this CPU are unknown until G0.
- Up to 9 containerised test runs share 4 physical cores, so tests must carry no wall-clock assertions.
- 19 containers first meet at G3; whether the 60 s demo clock includes `compose up` is undecided.
- `StubNode` and P8's independent checks can drift from the real node and broker; B2 is the only guard.

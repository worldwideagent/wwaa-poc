## Reference C4 - Work packages and waves, Act 1 first

**Conventions**
- `core/` = `protocol/wwaa_core/`, `led/` = `protocol/wwaa_ledger/`, `svc/` = `protocol/services/`.
- Each package also owns `tests/<plane>/<id>/`, `mk/<id>.mk` and `tests/plugins/<id>.py`; apps keep tests in `apps/<x>/tests/`.
- Blank Check = `make wp WP=<id>`: ownership diff, `ruff`, `pytest` in `docker run --rm --network none` on that plane's base image, worktree read-only. No crypto mocks, no wall-clock assertions.
- Later acts plug in behind frozen dispatch tables (`led/txtypes.py`, `svc/agent_node/ports.py`); a missing module fails closed; unbuilt services run `deploy/stub/`.
- M1 rows take seats first.

| ID | Wave | Title | Owns | Needs | Check | M |
|---|---|---|---|---|---|---|
| 0A | 0a | Repository, tooling, base images | `LICENSE`, `.gitignore`, `Makefile`, every `pyproject.toml`, `OWNERS.yaml`, `tools/{check_ownership,lock}.py`, `deploy/base/`, `docs/design/` | - | `make base smoke` | M0 |
| 0B | 0b | Core contracts; tag, reason-code, action registries | `core/{canonical,dst,errors,actions}.py`, `core/types/`, `protocol/schemas/wire/`, `svc/{isolated_signer,cold_device}/protocol.py`, `led/txtypes.py`, `svc/agent_node/ports.py` | 0A | `make contracts-check` | M0 |
| 0C | 0b | Import contracts, static lints, canaries | `.importlinter`, `BOUNDARIES.md`, `tools/{vocab,ast}_lint.py`, `tests/boundary/static/` | 0A | `make boundaries-static` | M0 |
| 0D | 0b | Name registry, compose skeleton, Dockerfiles | `deploy/services.manifest.yaml`, `deploy/compose*.yaml`, `deploy/images/`, `deploy/stub/`, `tests/boundary/topology/` | 0A | `make topo-smoke` | M0 |
| 0V | 0b | Golden-number generator | `tools/golden_numbers.py`, `tests/fixtures/contract/golden_numbers.json` | 0A | `make golden-check` | M0 |
| 0K | 0b | Known-answer vectors | `protocol/schemas/vectors/`, `tools/vectors.py` | 0A | `make vectors-check` | M0 |
| 0H | 0b | Vendored htmx | `third_party/htmx/`, every `static/vendor/htmx.min.js` | 0A | `make htmx-check` | M0 |
| 0S | 0c | OpenAPI snapshots, generated SDK models | `protocol/schemas/*.openapi.json`, `VERSIONS.lock`, `tools/gen_sdk.py`, `sdk/wwaa_app_sdk/{models,api}.py` | 0B | `make contracts-check` | M0 |
| P1a | 0c | Crypto, public half | `core/crypto_pq/{__init__,public,sealed,selftest}.py` | 0B,0K | | M0 |
| P1b | 0c | Crypto, secret-key half; only signer, cold-device, validators and red team import it | `core/crypto_pq/secret.py` | 0B,0K | | M0 |
| 0T | 0d | Conftests, plugin loader, signature cap | `tests/conftest.py`, `tests/*/conftest.py`, `tests/plugins/__init__.py` | P1a,P1b | | M0 |
| 0N | 0d | Benchmark gate | `tools/bench_pq.py` | P1a,P1b | `make bench` | M0 |
| S1 | 0d | SDK client, event poller, `StubNode` | rest of `sdk/wwaa_app_sdk/` | 0S | | M0 |
| 0R | 0d | Read-only walk of Acts 1-4 | none | 0B,0D,0S,0V | gap list empty, then `make g0` | M0 |
| P2 | 1 | Demurrage, hold arithmetic, spec accrual | `core/{demurrage_q64,accrual_spec}.py`, `core/vouch/{__init__,holds}.py` | 0B,0V | | M1 |
| P3 | 1 | Journal, posting apply | `led/{journal,apply}.py`, `led/sql/` | 0B,0V | | M1 |
| P4 | 1 | SPINE store | `core/spine/` | 0B | | M1 |
| P5 | 1 | Mandates, broker | `core/{mandates,broker}.py` | P1a,0T,0V | | M1 |
| P6 | 1 | Envelopes, terms, sealed delivery | `core/wwap.py` | P1a,0T | | M1 |
| P7 | 1 | Merkle, checkpoint, quorum | `led/{merkle,checkpoint,quorum}.py` | P1a,0T | | M1 |
| P8 | 1 | Isolated signer | rest of `svc/isolated_signer/` | P1b | | M1 |
| P9 | 1 | Cold-device | rest of `svc/cold_device/` | P1b | | M1 |
| D1 | 1 | Edge-proxy relay | `deploy/edge/` | 0D | | M1 |
| D2 | 1 | `vol-init`, `bootstrap` | `deploy/vol-init/`, `svc/bootstrap/` | 0D,P1a | | M1 |
| A1 | 1 | Host app, Act 1 screens | `apps/openstay_host/` | S1,0H | | M1 |
| A2 | 1 | Guest app, Act 1 screens | `apps/wwaaa_client/` except `proposer/` | S1,0H | | M1 |
| Q1 | 1 | Proposer harness, scripted proposer, payloads | `apps/wwaaa_client/proposer/` except `live_openai.py` | S1 | | M1 |
| P10 | 1 | SPINE-BOM | `core/spine_bom/` | 0B | | M2 |
| P11 | 1 | Royalty allocator | `core/vouch/royalty.py` | 0B,0V | | M2 |
| Y1 | 1 | Second verifier primitives, clean-room | `protocol/wwaa_verify2/` except `bundle/` | 0K | | M3 |
| N1a, N1b, N1c | 2 | Node: API listener; border; runtime | `svc/agent_node/{api,border,runtime}/`, one each; N1c also `__main__.py` | P4-P8 | | M1 |
| N2 | 2 | Sequencer, validators | `svc/ledger_node/` except `watchtower/` | P2,P3,P7 | | M1 |
| N3 | 2 | Owner console, every approval card | `svc/owner_console/` | P5,P9,0H | | M1 |
| N4 | 2 | Inspector, GET-only | `svc/inspector/` | P3,P4,P7,0H | | M1 |
| H1 | 2 | Scenario-runner, Act 1 script | `scenarios/narrative/` except `act2.py`, `act3.py` | A1,A2 | | M1 |
| H2 | 2 | Demo control page | `scenarios/control/` | 0S,0H | | M1 |
| P12 | 2 | Bundle, dispute arithmetic | `core/bundle.py`, `core/vouch/dispute.py` | P2,P6 | | M3 |
| P13 | 2 | Evidence, decision record, bond arithmetic | `led/{evidence,decision}.py`, `core/vouch/bond.py` | P2,P7 | | M4 |
| A3 | 2 | Nomad app | `apps/nomad_client/` | S1,0H | | M3 |
| A4 | 2 | Turnover oracle app | `apps/turnover_oracle/` | S1 | | M2 |
| K0 | 2 | Red-team actor runtime | `scenarios/redteam/common/` | P1b,P6 | | M4 |
| Y2 | 2 | Second verifier bundle layer, sidecar | `protocol/wwaa_verify2/bundle/`, `svc/import_verifier/` | Y1 | | M3 |
| E1 | 3 | Act 1 end to end, lost acknowledgement | tests only | all M1 rows | `make test-stack ACT=1` | M1 |
| B2 | 3 | Runtime boundary probes | `tests/boundary/runtime/` | all M1 rows | `make boundaries-stack` | M1 |
| N5 | 3 | Node extension: promotion, BOM | `svc/agent_node/ext/promotion.py` | N1c,P10,P11 | | M2 |
| N6 | 3 | Node extension: export, import gate, rebind | `svc/agent_node/ext/portability.py` | N1c,P12,Y2 | | M3 |
| N7 | 3 | Watchtower | `svc/ledger_node/watchtower/` | N2,P13 | | M4 |
| A1b, A2b, N4b | 3 | Later-act screens, panels; same owner, one increment per milestone | that lane's paths | A1,A2,N4 | | M2-M4 |
| E2 | 4 | Act 2 | `scenarios/narrative/act2.py` | N5,A4,A1b,A2b | `make test-stack ACT=2` | M2 |
| Y3 | 4 | Verifier differential, negative controls | `tests/boundary/verify2/` | Y2,N6 | | M3 |
| E3 | 4 | Act 3, client parity | `scenarios/narrative/act3.py` | N6,A3,A2b,Y3 | `make test-stack ACT=3` | M3 |
| E4a, E4b | 4 | Attacks 1-3; attacks 4-6 | `scenarios/redteam/rt{1,2,3}/`; `scenarios/redteam/rt{4,5,6}/` | K0,Q1,N7 | `make test-stack ACT=4` | M4 |
| Q2 | 5 | Live proposer adapter | `apps/wwaaa_client/proposer/live_openai.py` | Q1 | | M5 |
| D3 | 5 | `lan`, `ollama` profiles proven | tests only | D1,Q2 | `make test-profiles` | M5 |
| X1 | 5 | Documents | root `*.md` except `BOUNDARIES.md`; `docs/` except `design/` | handbacks | `make docs-check` | M5 |
| RV1-RV6 | 5 | Reviews: protocol, apps, boundary, timing, viewport, honesty | none | G4 candidate | findings closed | M5 |

### Concurrency on 4 cores

60 package runs, 6 reviews, 5 gate passes.

| Wave | Seats | Why |
|---|---|---|
| 0a | 1 | no repository yet; the liboqs build uses every core |
| 0b | 6 | only 0D builds or starts containers |
| 0c, 0d | 3, 4 | short; 0N is measured alone at G0 |
| 1, 2 | 8 | 16 and 14 agents queue for seats, M1 first |
| 3, 4 | 6, 5 | the single stack is the bottleneck |
| 5 | 4 | only the timing review runs containers |

Serialised by `tools/lock.py` (locks in the shared git directory):
- `test`, 3 slots, every `wp`: three parallel signers already run a third slower each (Appendix N); one core stays with the Docker VM; agents are otherwise network-bound. Nine parallel test containers do not fit (Audit K3).
- `build`, 1 slot: image builds; only 0A, 0D and the integrator build.
- `stack`, exclusive, drains `test`: `topo-smoke`, `up`, `test-stack`, `boundaries-stack`, `demo`; fixed subnets and loopback ports allow one stack.
- Timed runs (`bench`, the 60-second wrappers of `test` and `demo`): integrator only, idle machine.

### Shared files

| File | Sole writer | Others extend by |
|---|---|---|
| `pyproject.toml` files | 0A | auto-discovery; new dependency = contract change |
| `Makefile` | 0A | `mk/<id>.mk` |
| compose files, name registry | 0D | request to integrator |
| registries, schemas | 0B, 0S | contract change |
| conftest files | 0T | `tests/plugins/<id>.py` |
| `.importlinter`, `BOUNDARIES.md` | 0C | contract change |
| `OWNERS.yaml`, POC-DEC register | integrator after freeze | handback |

### Branches, worktrees, merge order
- 0A runs `git init -b main`; no remote, no push, no force.
- One worktree per package outside the repository: `git worktree add ../WWAA-wt/<id> -b wp/<id> <latest tag>`.
- Packages stage owned paths only (never `git add -A`) and refresh with `git merge main`.
- Only the integrator, never a package author, writes `main`: `git merge --no-ff wp/<id>`, re-run the check; red returns to the owner with the log.
- A passing later-milestone package is tagged `ready/<id>` and merged after the earlier gate; dependants merge the `ready/` tags they need.
- Merge order: contract changes, `core/`, `led/`, `svc/`, `sdk/`, `apps/`, `deploy/`, `scenarios/`, boundary and end-to-end tests; then `make test`.

### Contract defect after the freeze
1. The finder cannot edit a frozen path (ownership check fails); it files `CR-<n>` in its handback and continues elsewhere.
2. The integrator rejects or amends in the same pass.
3. Amend: contract owner re-spawned on `cr/<n>`; snapshots, SDK, `VERSIONS.lock`, vectors and golden output regenerated by tool only; `make contracts-check golden-check boundaries-static`; merge; tag `w0-frozen.<n>`; live worktrees merge `main` and re-run checks.
4. Additive: nobody pauses. Breaking (rename, removal, new required field, changed meaning, bytes, tags, numbers): consumers pause until the re-tag; POC-DEC entry; `/agent/v1` edited in place before G1, `/agent/v2` after.

### Gates (integrator; every command exits 0; tag `g<n>` on success)

| Gate | Closes | Checklist |
|---|---|---|
| G0 | M0 | `make g0` (`base smoke contracts-check golden-check vectors-check htmx-check boundaries-static`); `make topo-smoke`; `make bench` (128s signing above 2.0 s: fewer blocks or a tuned liboqs build, never another algorithm); 0R gap list empty; tag `w0-frozen` |
| G1 | M1 | `make test` (offline, under 60 s, at most 23 128s and 80 128f signatures); `make test-apps` (app images); `make build up` (detached, healthy); `make test-stack ACT=1` (one-off container); `make boundaries-stack`; `make demo ACT=1`; Act 1 by hand at 375 px |
| G2 | M2 | G1 plus `ACT=2`: owner-approved promotion; one-block split equals the golden numbers |
| G3 | M3 | G2 plus `ACT=3`: both import reports byte-identical; negative controls refused; both guest apps pass Act 1 on identical protocol image digests |
| G4 | M4, M5 | G3 plus `ACT=4`: six attacks in pytest and from the control page; `make demo` warm narrative under 60 s, at most 10 blocks and 5 cold-root signatures, start-up reported separately; `make boundaries test-profiles docs-check`; reviews closed |

### CHOICES MADE
- Crypto, SDK client and conftests built in Wave 0, so vectors, benchmark and signature cap freeze at G0; Appendix I lost.
- Eight seats on three test slots, not nine parallel container runs; Appendix I lost.
- Gates close milestones one to one; Appendix I's layer gates lost.
- Name registry owned by 0D, not 0B; Appendix I lost.
- App tests in `apps/<x>/tests/`; Appendix H lost.
- `OWNERS.yaml`, one owner per path; Appendix F's joint CODEOWNERS lost.
- Client parity gates at G3, once Nomad exists; Appendix F lost.
- A breaking change before G1 edits `/agent/v1` in place; Appendix F lost.

### GAPS
- Not visible: Audit K4, Reviews V1 to V6.
- Generator path and output file are named nowhere; default as row 0V.
- Mesh border, ledger, owner, inspect, cold-device and `harness.v1` interfaces are undefined (Audit K2); default: 0B and 0S define them, 0R walks all four acts.
- Clock advance and the lost-acknowledgement fault on a running stack have no owner; default: demo-only `harness.v1` operations in N2 and N1c, called by H2.
- No tool is named for the phone-width check; default: static app tests, the by-hand step at G1, RV5.

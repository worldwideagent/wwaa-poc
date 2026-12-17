## Review V6 - Can many agents build this without colliding, Act 1 first?

| ID | Sev | Problem | Evidence | Exact edit |
|---|---|---|---|---|
| V6-01 | blocker | Waves are horizontal layers, so M1 lands last. Boundary row 13 also pulls Nomad into M1. | App. I: first booking at G3 after 25 of 37 runs; the Act 1 test is E1 `scenarios/acts_1_2` in W4. Plan: "nothing later is integrated until the gate before it is green"; row 13 "both pass Act 1". | Replace G1-G4 with the table below. Add: "A gate needs only its row's packages; lane L merges after tag `m1`. Rows 1-12 gate M1 on compose profile `m1`; row 13 gates M3." |
| V6-02 | blocker | `w0-frozen` would freeze contracts the rulings forbid. | 0B "OpenAPI for Local Agent, webhook", S1 "webhook router", A.6, against R10; `scenarios/{acts_1_2,...}` against R17; 19, 21, 23 containers (I, N, plan). | Before the freeze: delete A.6 and `PUT /handlers`; S1 delivers an event-feed poller; use R17's harness paths; give `edge-proxy`, `key-ceremony`, `cold-device`, `scenario-runner`, `redteam-actor` and the clock and `drop_ack_once` control API an owner. |
| V6-03 | blocker | The OpenAPI snapshot is written in W0, then byte-compared against routes N1a writes in W3. | A.7: "regenerates in-process and byte-compares". | "0B owns `svc/*/api/routes.py` (declarations and models; bodies call `ports.py`) and generates the snapshot from them. N1a-c implement ports only." |
| V6-04 | major | No procedure for contract defects after the freeze; the integrator is "never a WP author" yet "amends" the contract. | App. I, Gates. | "Steward C0 (the 0B role) alone writes frozen paths. A WP files `ccr/<ID>-<nn>.yaml` in its own tree and continues behind an xfail. Additive changes ship as `w0-frozen.N`, at most twice per wave; live worktrees `git merge` the tag. Breaking changes wait for the next gate unless they block M1." |
| V6-05 | major | Path ownership cannot hold: three test layouts, unowned shared files. | H: one `test_act4.py` for E3 and E4; I: `tests/<plane>/<ID>/`. `.importlinter`, `BOUNDARIES.md`, htmx copies, `make setup/web/test` unowned. `CODEOWNERS` (F.7) and `OWNERS.yaml` (I). | "Tests live in `tests/<plane>/<ID>/`, one file per red-team case. 0A owns root config, `BOUNDARIES.md`, vendored htmx and aggregate Make targets; fragment targets are prefixed `<id>-`. `OWNERS.yaml` is the only ownership file." |
| V6-06 | major | The sign and time budget is global, packages are local, the caps disagree. | 128s caps: H 14, N 23, T 15. 0A owns `tests/conftest.py` before `crypto_pq` exists. H "session fails at 60" against I "no wall-clock assertions". | "P1 owns `tests/_forge/` (session keys, golden chain, sign counter). `OWNERS.yaml` carries a 128s allowance per WP, summing to the cap `make bench` fixes. The 60 s limit is asserted only in the integrator's exclusive run." |
| V6-07 | major | Worktrees share one Docker daemon and one agent sandbox. | One compose project name, fixed ports, global image tags; Review T rows 1 and 7 (sockets and SQLite fail on bind mounts); agent shells reset to the main tree. | "Worktrees sit at `<repo>/.wt/<ID>`, ignored by git, ruff, pytest and build contexts. `make wp` mounts the worktree read-only into the gate's base image (tag = lock hash) with `--tmpfs /tmp`. WP agents never build images or start compose, and commit only to `wp/<ID>`; nothing is pushed. The integrator checks ownership on each branch diff, merges `--no-ff` in dependency order, then runs the gate once." |
| V6-08 | major | "Peak 9 concurrent" is unsupported. | Read today: 4 cores, 8 threads, 16 GB; Docker VM 8 CPUs, 7.75 GiB. N.1: four hash threads run 1.7x slower each. | "At most 8 authoring agents, 3 concurrent `make wp` containers, one holder of the stack." |

**Corrected waves** (`m1` stack: 14 containers plus one-shots; 24 runs to M1 against 31)

| Wave | Package | Owns | Needs | Done-check |
|---|---|---|---|---|
| W0 | 0A | root files, `tools/`, `deploy/base/`, stub `__main__.py` per service | - | `make base bench` |
| W0 | 0B | App. I list, `api/routes.py`, event feed, control API | 0A commit | `make contracts-check` |
| W0 | P1 | `core/crypto_pq/`, `tests/_forge/` | base image | KAT, sizes, counter |
| W0 | 0R | `tests/e2e/act1/` | 0B | executable Act 1 test, xfail; tag `m0` |
| W1 (7) | P2a index, holds; P3; P4a Episodes, State; P8; S1; B1; D1a | App. I paths; D1a: `m1` profile, edge-proxy, key-ceremony | `m0` | `make wp`; D1a: stub stack healthy, real 128f sign over the socket |
| W2 (6) | P5; P6a envelopes, sealing; P7a checkpoint, quorum; A1; A2; C1 control page | App. I paths | W1 | `make wp`; apps: Act 1 screens at 375 px on `StubNode` |
| W3 (7) | N1a-c; N2a sequencer, validators; N3a mandate card, cold-device; H1a narrative; B2a | App. I paths | W2 | in-process Act 1 green |
| M1 | integrator | - | W3 | stack Act 1, lost-ack, rows 1-12, by hand; tag `m1` |
| L (from `m0`, merged after `m1`) | P2b royalty; P4b promotion, BOM; P6b bundle; P7b, N2b watchtower; N3b; N4; A3; A4; red-team harness; X1 | App. I paths | `m0` | `make wp` |

**Three risks most likely to stall**
1. Contract churn through one integrator at W3. Mitigation: V6-02 to V6-04; 0R's executable Act 1 test is the single target.
2. The stack first meets late and is a singleton. Mitigation: D1a's stub stack at W1; integrator-only builds.
3. Packages pass alone, the merged suite breaks the sign cap or 60 s. Mitigation: bench first, V6-06 allowances, exclusive timed runs.

**STILL UNVERIFIED**
- Audit K4 and Appendix P were not in the journals; neither was read.
- Whether sub-agents can write and commit in `.wt/` worktrees without a permission prompt per call.
- `make wp` duration and memory per container; the three-slot cap is an estimate, nothing was run.
- Whether FastAPI's generated OpenAPI is byte-stable under the pinned versions.

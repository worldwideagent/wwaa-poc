# Limitations and reconciliation

## What this proof of concept is not

This is an independent, unofficial demonstration of selected ideas, not a reference implementation of WWAA. It is not reviewed or endorsed by the specification's publisher and has no affiliation with Airbnb, Mozilla or NIST. It is not production-ready, has not been audited, and makes no quantum-safe claim. It must not be used to protect anything of value.

KNC here is a non-redeemable fixture credit with no value. The lock, sensors, physical access, organisational boundaries, and multi-party setting are local simulations. No real payment rail, identity system, external model, or multi-machine deployment is included. The draft itself reports no supplied implementation or deployment benchmark (v5.3 p.28).

Primitive crypto, independent verify-only primitives, integer money arithmetic, core contracts, static boundary checks, story fixtures, the generated SDK (`sdk/wwaa_app_sdk/`), four node-connected applications (`apps/`), the live demo control page (`scenarios/control/`), agent nodes with their deterministic gate (`protocol/wwaa_services/agent_node/`), isolated signer daemons (`protocol/wwaa_services/isolated_signer/`), simulated cold device (`protocol/wwaa_services/cold_device/`), owner console (`protocol/wwaa_services/owner_console/`), inspector (`protocol/wwaa_services/inspector/`), and the keyless ledger sequencer with three SLH-DSA-SHAKE-128s validators (`protocol/wwaa_services/ledger_node/` and `protocol/wwaa_ledger/`) exist on this branch and run together in the local Docker Compose stack (`docker-compose.yml`). Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. These M1 gate items are still open: the automated stack audit (the `tests/e2e` services adapter that re-verifies every signature and the zero-sum journal); `make demo`, `make test-stack` and `make audit` (still planned); a recorded 375 × 812 audit of every page. Later-milestone services (`watchtower`, `nomad-verify2`, and `redteam-actor`) remain stubbed. A passing package test is evidence about that package, not a statement of protocol conformance.

## Departures from the brief and the specification

The approved plan's departure table is preserved below, with page citations and register links. “PoC” distinguishes current code from planned work; it does not move planned behaviour into the present.

| Brief asked | Specification says | PoC decision and current state | Register |
|---|---|---|---|
| SLH-DSA-128s/128f and FrodoKEM | Candidate tiers are 256s, 256s with ML-DSA-87, and ML-DSA-65 (p.442); the KEM example is ML-KEM (p.444) | The category-1 suites and sealed-box primitive exist, below every candidate tier; inter-container HTTP is plaintext and there is no post-quantum transport claim | POC-DEC-01, POC-DEC-02, POC-DEC-26 |
| A “PQ blockchain” with validators | No native chain is needed (p.71); the reference uses a SQL ledger (p.155), with checkpoint material on p.464 | SQLite double-entry journal (`protocol/wwaa_ledger/`), keyless sequencer, and three local SLH-DSA-SHAKE-128s validators providing two-of-three issuer finality exist and run in the compose stack; Act 1 runs end to end on the stack, and the M1 gate remains open | POC-DEC-04 |
| OmniRoot is a Merkle root of events | OmniRoot commits to visibility compartments (p.242); history root is separate (p.464) | Cumulative `history_root` covers events; `omniroot` applies the p.242 encoding to PoC-selected ledger sub-state roots, not visibility compartments | POC-DEC-05 |
| Decision 183 and VOUCH-HOLD/1.1 | The register ends at DEC-182 (p.77); SYS-011 is on p.159 | These are brief-only names; Q64.64 is labelled a PoC extension and the draft accrual function exists separately | POC-DEC-06 |
| Holds, bonds, and escrow decay | SYS-009 excludes escrow, disputed funds, payables, and reserves (p.158) | The arithmetic and demo ledger decay them as the brief asks, contravening SYS-009, while the draft accrual function is tested standalone | POC-DEC-07 |
| Closed-form index and integer shares | The brief's representation is not SYS-011 (pp.158-159) | An iterated index and booked/reference-epoch accounts exist because repeated rounding is path-dependent and literal shares can leave holds one unit short | POC-DEC-32 |
| Two percent to commons | Audit or clearing is the default (p.143); a commons share needs accepted tariff terms (pp.127, 135) | Fee arithmetic exists and account names are fixture labels; Act 2 accepted-tariff settlement on the stack remains planned | POC-DEC-08, POC-DEC-09 |
| Watchtower slashes with a superlinear schedule | Finding precedes forfeiture (SYS-020, p.163); automatic slashing is rejected (p.63); no watchtower is defined | Bond arithmetic and ledger evidence/freeze handlers exist; the watchtower container is still a stub for M4 and appeal is only a recorded field | POC-DEC-11 |
| `believed=False` | Status is derived; five memory classes are on pp.85-87 and no such flag is defined | SPINE memory with event-derived status exists (`protocol/wwaa_core/spine/`); no `believed` flag is defined | POC-DEC-15 |
| Sub-agent mandate chains | The mandate sketch has no parent field (p.555); this is new design work | Depth-one attenuation rules exist in `protocol/wwaa_core/mandates/`; M4 red-team stack verification remains planned | POC-DEC-13 |
| One 600-KNC, nine-field, three-action mandate | The sketch has nineteen fields (p.555) | Per-booking nineteen-field mandates and an alias table exist because 600 cannot fund the first lock and the later 410-KNC booking; extra required actions are explicit | POC-DEC-23 |
| Five principals, each with a hot key | No five-runtime demo is prescribed; rights accounting appears on pp.127 and 143 | The two upstream labs are seeded as cold-root-keyed payees without agent runtimes; Act 2 settlement remains planned | POC-DEC-24 |
| Epoch “kill switch” | A network-wide kill switch is prohibited (CRY-032, p.449) | Cold-root-signed per-account policy-epoch bumps exist in the ledger and node; prior holds remain binding; M4 stack verification remains planned | POC-DEC-12 |
| One relative signer socket, mode 0600 | CLI-001 proposes process, credential, and IPC separation (p.366) | Three typed sockets (`delegate`, `adjudicator`, `kem`), mode 0660, distinct user IDs, and peer-user checks exist in `protocol/wwaa_services/isolated_signer/` | POC-DEC-25 |
| Pure-Python slhdsa fallback | Explicit dependencies and incomplete-work disclosure are required (pp.439-444, 460) | No fallback exists; the pinned liboqs self-test fails closed | POC-DEC-26 |
| Independent rival client | CLI-020 and CLI-024 require independent implementation evidence (pp.370-371) | Nomad shares the protocol runtime and SDK; `nomad-verify2` is still stubbed and `protocol/wwaa_verify2/` covers primitives only, so CLI-020 and CLI-024 remain unmet | POC-DEC-18 |
| Access code delivered to the booked guest | A shared static code cannot support person-bound access (p.279) | Sealed delivery exists in the node and guest app; the simulated code carries the exact label “static, not person-bound” | POC-DEC-30 |
| Prompt injection is blocked | Harmful in-scope actions remain possible (DEC-110, p.62) | Only out-of-mandate effects stop before signing; harmful permitted choices remain; M4 attack scenarios on the stack remain planned | POC-DEC-16 |
| KNC | KNC is a working name with no established issuance or value (pp.25, 586) | Qualified, exponent-six, non-redeemable test credit (`knc:fixture:wwaa-poc`) exists in the arithmetic and ledger | POC-DEC-20 |
| Fast tests and demo each under sixty seconds | No implementation benchmark is supplied (p.28) | The target covers only the fast tier and a narrative on a running stack; builds and startup are separate. Scripted Act 1 has been timed (see the README); the sixty-second figure is not an accepted gate | POC-DEC-27 |
| One interactive dashboard on port 8080; Tailwind or React | No framework is prescribed; trust boundaries are discussed on pp.330 and 368 | A GET-only inspector on 8080 (`protocol/wwaa_services/inspector/`), demo controls on 8084 (`scenarios/control/`), and server-rendered htmx pages exist and run in compose | POC-DEC-28 |
| Flat layout, root Dockerfile, bare host pytest | Deployment separation is left to implementations (p.366) | The three-plane layout, per-plane service images (`deploy/images/`), compose files (`deploy/`), and per-plane test containers govern | POC-DEC-29 |
| “wwaaa-client”, “conformance suite”, Mozilla review | WWAAA is the draft's application name (pp.326, 366); vendor examples imply no commitment (p.30) | The brief's package name (`apps/wwaaa_client/`) remains an untrusted UI only; no profile, review relationship, or affiliation is claimed | POC-DEC-21, POC-DEC-22 |

## Further reconciliations

These entries cover design details that do not fit the plan's original departure rows.

| Topic | Decision and evidence state | Register |
|---|---|---|
| Tagged digests | Primary canonical JSON and tagged 64-byte SHAKE256 modules (`protocol/wwaa_core/canonical.py`, `protocol/wwaa_core/dst.py`) and independent verify-only primitives (`protocol/wwaa_verify2/`) exist (pp.441, 485) | POC-DEC-03 |
| Upstream rights | Nested allocation and SPINE-BOM structures exist, while Act 2 signed tariff binding and settlement on the stack remain planned (pp.224, 416) | POC-DEC-10 |
| Gate result | `ALLOW`, `DENY`, and `INDETERMINATE` under RGT-012 (pp.110-111) exist in the deterministic gate (`protocol/wwaa_core/broker/`, `protocol/wwaa_services/agent_node/runtime/gate_runner.py`) and isolated signer daemon (`protocol/wwaa_services/isolated_signer/`); Act 1 runs end to end on the stack, and the M1 gate remains open | POC-DEC-14 |
| Simulated setting | Physical devices, operators, networks, and value are simulations by design; Act 1 services and labels run in compose, while Act 2–4 workflows remain planned (pp.279, 370-371, 444) | POC-DEC-19 |
| Operation stages | The PoC uses a small closed operation-stage registry (`protocol/wwaa_core/errors.py`), not the draft's complete payment state machine (p.275) | POC-DEC-31 |
| Refundable hold release | Before a refundable hold's time limit, the payee alone may release it via a gated `HOLD_RELEASE` drafted from the host app and addressed to the payer; the ledger refuses a release signed by anyone else, and at the time limit the default pinned in the terms executes (ruling 23, superseding earlier payer-side release notes in rulings 9 and 12) | POC-DEC-14 |
| Nine-block story budget | On the real ledger every mandate registration, clock advance, and settlement produces a block; blocks are counted and reported rather than squeezed, so the story's nine-block budget is a target to revisit when batching is designed, not an acceptance gate (ruling 22) | POC-DEC-04 |

## Known weaknesses

- The selected SLH-DSA and FrodoKEM parameter sets are below every candidate tier on pp.442 and 444. They demonstrate algorithm plumbing and exact byte handling, not the draft's target cryptographic profile.
- liboqs 0.17.0 uses portable C here; that implementation is not constant-time and has not been validated for this use. The sealed-box composition has not been independently reviewed.
- Inter-container transport is plain HTTP. Build-time classical TLS and plaintext runtime links prevent any end-to-end post-quantum transport claim under CRY-016 (p.444).
- One operator, one Docker daemon, one kernel, and one machine control every validator and owner. Two-of-three signatures do not provide Byzantine-fault-tolerant consensus or organisational independence (pp.241, 464).
- One simulated `cold-device` container holds all cold roots. It is an online container, not offline hardware, and compromise of that container or the Docker host compromises every demo owner (POC-DEC-17).
- The independent verifier currently covers primitives only. It does not yet verify a journal, checkpoint chain, active-state bundle, or complete import.
- Prompt-injection limits come from mandate checks, not from understanding hostile text. A broad mandate can still authorise a harmful choice (DEC-110, p.62).
- Bond recovery covers a mechanical contradictory-signature predicate and finite pledged cover. It does not establish what happened in the physical world; an appeal field has no process behind it (SYS-020, p.163).
- The sham-buyer scenario is one parameterised arithmetic case. It does not establish universal Sybil resistance, cross-organisation atomicity, or solvency beyond the fixture.
- Large signatures and plaintext application payloads have no deployed backpressure or denial-of-service evaluation on this branch.
- `make web` passes a random per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) as container environment to the control page and hooked services; that token is visible to `docker inspect` on the host and lets a holder advance ledger time and inject faults (such as dropped acknowledgements) on the nodes (ruling 22). Plain `make up` leaves hooks off and the token empty.
- Resetting the demo or switching between hooks-off (`make up`) and hooks-on (`make web`) requires `make down VOLUMES=1` because the bootstrap genesis record persists the hooks switch (ruling 22).
- Mandate recipient scoping is looser than the design's per-deal recipient rules (ruling 22): both apps' mandate requests (`apps/wwaaa_client/` and `apps/openstay_host/`) name every genesis peer returned by `GET /agent/v1/peers`, with no per-deal or user-chosen recipient selector in either form, and a guest search sends a `DISCOVER` envelope carrying the search region to every peer named in the mandate.
- Node-issued content-ID enforcement is incomplete (ruling 22): when pinning terms (`protocol/wwaa_services/agent_node/runtime/gate_runner.py`), the node checks `app_terms.app_schema_cid` against registered schemas and `bond_ref` against the caller's genesis bond, but `release_rule_digest`, `completion_predicate_digest`, and `dispute_policy_digest` are not yet verified as node-issued through `POST /app-schemas`. Refusing content ids the node did not issue is deferred to a later round.
- The story's nine-block budget is a target, not an acceptance gate (ruling 22): every mandate registration, clock advance, and settlement produces a block on the real ledger, and blocks are counted rather than squeezed.
- Refundable hold release before the hold's time limit is payee-only (ruling 23): only a gated `HOLD_RELEASE` signed by the payee is accepted before the time limit, and the ledger refuses a release signed by the payer or any other account; at the time limit the default pinned in the terms executes.

## Specification requirements stated as unmet

- **Candidate cryptographic tiers (p.442):** unmet by deliberate brief selection; POC-DEC-01.
- **P1 HTTPS exchange (p.35) and CRY-016 transport expectations (p.444):** unmet by the plaintext container network.
- **SYS-009 exclusions (p.158):** contravened by the brief's decaying-hold and decaying-bond demo arithmetic and ledger; the standalone draft accrual function does not repair that departure.
- **CLI-020 and CLI-024 independent implementation (pp.370-371):** unmet; the second app shares the runtime and the second verifier is primitives-only today.
- **Person-bound physical access (p.279):** not implemented or claimed for the static simulated code.
- **A complete V1 local workflow (p.460):** unmet as an accepted workflow today; although the node-connected compose stack, deterministic gate, isolated signers, apps, and signing ledger exist and run, and Act 1 runs end to end on the stack, scripted and by hand, the M1 gate remains open, and Act 2–4 workflows remain planned.
- **Independent review of cryptographic composition and operational isolation:** not established. Process separation on p.366 is a deployment proposal, and this PoC's container arrangement has not undergone external review.

The full numbered register is generated at `docs/register/POC-DEC.md`; its JSON source is `docs/register/poc-dec.v1.json`.

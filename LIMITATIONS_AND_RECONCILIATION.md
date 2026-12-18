# Limitations and reconciliation

## What this proof of concept is not

This is an independent, unofficial demonstration of selected ideas, not a reference implementation of WWAA. It is not reviewed or endorsed by the specification's publisher and has no affiliation with Airbnb, Mozilla or NIST. It is not production-ready, has not been audited, and makes no quantum-safe claim. It must not be used to protect anything of value.

KNC here is a non-redeemable fixture credit with no value. The lock, sensors, physical access, organisational boundaries, and multi-party setting are planned simulations. No real payment rail, identity system, external model, or multi-machine deployment is included. The draft itself reports no supplied implementation or deployment benchmark (v5.3 p.28).

Primitive crypto, independent verify-only primitives, integer money arithmetic, core contracts, static boundary checks, story fixtures, and three standalone applications plus a demo control page exist on this branch. The applications and control page use built-in sample data and are not connected to a node; node-connected end-to-end workflows are planned. A passing package test is evidence about that package, not a statement of protocol conformance.

## Departures from the brief and the specification

The approved plan's departure table is preserved below, with page citations and register links. “PoC” distinguishes current code from planned work; it does not move planned behaviour into the present.

| Brief asked | Specification says | PoC decision and current state | Register |
|---|---|---|---|
| SLH-DSA-128s/128f and FrodoKEM | Candidate tiers are 256s, 256s with ML-DSA-87, and ML-DSA-65 (p.442); the KEM example is ML-KEM (p.444) | The category-1 suites and sealed-box primitive exist, below every candidate tier; inter-container HTTP is planned plaintext and there is no post-quantum transport claim | POC-DEC-01, POC-DEC-02, POC-DEC-26 |
| A “PQ blockchain” with validators | No native chain is needed (p.71); the reference uses a SQL ledger (p.155), with checkpoint material on p.464 | SQL journal plus local two-of-three signed checkpoint blocks and issuer finality are planned | POC-DEC-04 |
| OmniRoot is a Merkle root of events | OmniRoot commits to visibility compartments (p.242); history root is separate (p.464) | Planned `history_root` covers events; `omniroot` applies the p.242 encoding to PoC-selected ledger sub-state roots, not visibility compartments | POC-DEC-05 |
| Decision 183 and VOUCH-HOLD/1.1 | The register ends at DEC-182 (p.77); SYS-011 is on p.159 | These are brief-only names; Q64.64 is labelled a PoC extension and the draft accrual function exists separately | POC-DEC-06 |
| Holds, bonds, and escrow decay | SYS-009 excludes escrow, disputed funds, payables, and reserves (p.158) | Existing pure arithmetic decays them as the brief asks; the planned demo ledger contravenes SYS-009, while the draft function is tested standalone | POC-DEC-07 |
| Closed-form index and integer shares | The brief's representation is not SYS-011 (pp.158-159) | An iterated index and booked/reference-epoch accounts exist because repeated rounding is path-dependent and literal shares can leave holds one unit short | POC-DEC-32 |
| Two percent to commons | Audit or clearing is the default (p.143); a commons share needs accepted tariff terms (pp.127, 135) | Accepted tariff terms are planned; only fee arithmetic exists, and account names are fixture labels | POC-DEC-08, POC-DEC-09 |
| Watchtower slashes with a superlinear schedule | Finding precedes forfeiture (SYS-020, p.163); automatic slashing is rejected (p.63); no watchtower is defined | Evidence, verified decision record, freeze, then later forfeiture under pre-accepted quadratic terms are planned; appeal is only a recorded field | POC-DEC-11 |
| `believed=False` | Status is derived; five memory classes are on pp.85-87 and no such flag is defined | Derived status is planned | POC-DEC-15 |
| Sub-agent mandate chains | The mandate sketch has no parent field (p.555); this is new design work | A labelled depth-one attenuation extension is planned | POC-DEC-13 |
| One 600-KNC, nine-field, three-action mandate | The sketch has nineteen fields (p.555) | Per-booking mandates and an alias table are planned because 600 cannot fund the first lock and the later 410-KNC booking; extra required actions are explicit | POC-DEC-23 |
| Five principals, each with a hot key | No five-runtime demo is prescribed; rights accounting appears on pp.127 and 143 | The two upstream labs are planned as cold-root-keyed payees with seed acceptance and no agent runtime | POC-DEC-24 |
| Epoch “kill switch” | A network-wide kill switch is prohibited (CRY-032, p.449) | A cold-root-signed per-account epoch bump is planned; prior holds remain binding | POC-DEC-12 |
| One relative signer socket, mode 0600 | CLI-001 proposes process, credential, and IPC separation (p.366) | Three typed sockets, mode 0660, distinct user IDs, and peer-user checks are planned | POC-DEC-25 |
| Pure-Python slhdsa fallback | Explicit dependencies and incomplete-work disclosure are required (pp.439-444, 460) | No fallback exists; the pinned liboqs self-test fails closed | POC-DEC-26 |
| Independent rival client | CLI-020 and CLI-024 require independent implementation evidence (pp.370-371) | Nomad will share the protocol runtime; only verify-only primitives exist, so CLI-020 and CLI-024 remain unmet | POC-DEC-18 |
| Access code delivered to the booked guest | A shared static code cannot support person-bound access (p.279) | The sealed-box primitive exists; the planned simulated code carries the exact label “static, not person-bound” | POC-DEC-30 |
| Prompt injection is blocked | Harmful in-scope actions remain possible (DEC-110, p.62) | Only out-of-mandate effects are planned to stop before signing; harmful permitted choices remain | POC-DEC-16 |
| KNC | KNC is a working name with no established issuance or value (pp.25, 586) | Qualified, exponent-six, non-redeemable test credit exists in the arithmetic | POC-DEC-20 |
| Fast tests and demo each under sixty seconds | No implementation benchmark is supplied (p.28) | The target covers only the fast tier and a narrative on a running stack; builds and startup are separate and unmeasured | POC-DEC-27 |
| One interactive dashboard on port 8080; Tailwind or React | No framework is prescribed; trust boundaries are discussed on pp.330 and 368 | A GET-only inspector on 8080, controls on 8084, and server-rendered htmx are planned | POC-DEC-28 |
| Flat layout, root Dockerfile, bare host pytest | Deployment separation is left to implementations (p.366) | The three-plane layout and per-plane test containers govern; only merged foundation packages exist | POC-DEC-29 |
| “wwaaa-client”, “conformance suite”, Mozilla review | WWAAA is the draft's application name (pp.326, 366); vendor examples imply no commitment (p.30) | The brief's package name remains only a planned untrusted UI name; no profile, review relationship, or affiliation is claimed | POC-DEC-21, POC-DEC-22 |

## Further reconciliations

These entries cover design details that do not fit the plan's original departure rows.

| Topic | Decision and evidence state | Register |
|---|---|---|
| Tagged digests | Independent tagged SHAKE256 and Merkle primitives exist; the primary canonical module is planned (pp.441, 485) | POC-DEC-03 |
| Upstream rights | Nested allocation exists, but accepted terms bound to a use receipt and immutable SPINE-BOM revision are planned (pp.224, 416) | POC-DEC-10 |
| Gate result | ALLOW, DENY, and INDETERMINATE are planned under RGT-012 (pp.110-111); no gate or signer daemon exists | POC-DEC-14 |
| Simulated setting | Physical devices, operators, networks, and value are simulations by design; their services and labels are planned (pp.279, 370-371, 444) | POC-DEC-19 |
| Operation stages | The brief's clearing labels will be a small PoC registry, not the draft's complete payment state machine (p.275) | POC-DEC-31 |

## Known weaknesses

- The selected SLH-DSA and FrodoKEM parameter sets are below every candidate tier on pp.442 and 444. They demonstrate algorithm plumbing and exact byte handling, not the draft's target cryptographic profile.
- liboqs 0.17.0 uses portable C here; that implementation is not constant-time and has not been validated for this use. The sealed-box composition has not been independently reviewed, and its enclosing sender-signature flow is still planned.
- Inter-container transport is planned as plain HTTP. Build-time classical TLS and plaintext runtime links prevent any end-to-end post-quantum transport claim under CRY-016 (p.444).
- One operator, one Docker daemon, one kernel, and one machine control every planned validator and owner. Two-of-three signatures do not provide Byzantine-fault-tolerant consensus or organisational independence (pp.241, 464).
- One simulated device will hold all cold roots. It is an online container, not offline hardware, and compromise of that container or the Docker host compromises every demo owner (POC-DEC-17).
- The independent verifier currently covers primitives only. It does not yet verify a journal, checkpoint chain, active-state bundle, or complete import.
- Prompt-injection limits come from mandate checks, not from understanding hostile text. A broad mandate can still authorise a harmful choice (DEC-110, p.62).
- Bond recovery covers a mechanical contradictory-signature predicate and finite pledged cover. It does not establish what happened in the physical world; an appeal field has no process behind it (SYS-020, p.163).
- The sham-buyer scenario is one parameterised arithmetic case. It does not establish universal Sybil resistance, cross-organisation atomicity, or solvency beyond the fixture.
- Large signatures and plaintext application payloads have no deployed border, body-limit, backpressure, or denial-of-service evaluation on this branch.
- Mandate recipient scoping is looser than the design's per-deal recipient rules (ruling 22): both apps' mandate requests (`apps/wwaaa_client/` and `apps/openstay_host/`) name every genesis peer returned by `GET /agent/v1/peers`, with no per-deal or user-chosen recipient selector in either form, and a guest search sends a `DISCOVER` envelope carrying the search region to every peer named in the mandate.
- Node-issued content-ID enforcement is incomplete (ruling 22): when pinning terms (`protocol/wwaa_services/agent_node/runtime/gate_runner.py`), the node checks `app_terms.app_schema_cid` against registered schemas and `bond_ref` against the caller's genesis bond, but `release_rule_digest`, `completion_predicate_digest`, and `dispute_policy_digest` are not yet verified as node-issued through `POST /app-schemas`. Refusing content ids the node did not issue is deferred to a later round.

## Specification requirements stated as unmet

- **Candidate cryptographic tiers (p.442):** unmet by deliberate brief selection; POC-DEC-01.
- **P1 HTTPS exchange (p.35) and CRY-016 transport expectations (p.444):** unmet by the planned plaintext container network.
- **SYS-009 exclusions (p.158):** contravened by the brief's decaying-hold and decaying-bond demo arithmetic; the standalone draft accrual function does not repair that departure.
- **CLI-020 and CLI-024 independent implementation (pp.370-371):** unmet; the second app shares the runtime and the second verifier is primitives-only today.
- **Person-bound physical access (p.279):** not implemented or claimed for the static simulated code.
- **A complete V1 local workflow (p.460):** unmet on this branch because discovery, quote, gate, durable recovery, applications, and ledger integration are planned.
- **Independent review of cryptographic composition and operational isolation:** not established. Process separation on p.366 is a deployment proposal, and this PoC's container arrangement has not undergone external review.

The full numbered register is generated at `docs/register/POC-DEC.md`; its JSON source is `docs/register/poc-dec.v1.json`.

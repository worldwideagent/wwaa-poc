# Limitations and reconciliation

## What this proof of concept is not

This is a working concept of an implementation of the WWAA v5.6 protocol, written by the specification's publisher. It is not a reference implementation of WWAA, and it has no affiliation with Airbnb, Mozilla or NIST. It is not production-ready, has not been audited, and makes no quantum-safe claim. It must not be used to protect anything of value.

The [v5.6 checkout demo](docs/design/CHECKOUT-5.6.md) models a single choice and one authority for all three roles. It uses a disposable Ed25519 test key stored in its own database, outside the Compose signer. It cannot provide independent multi-owner guarantees, production key isolation, offline rights or funded recovery on a decaying asset. The existing Compose applications use their original ledger and signature profiles. Earlier page numbers and the reconciliation register describe the v5.3 baseline.

KNC here is a non-redeemable fixture credit with no value. The lock, sensors, physical access, organisational boundaries, and multi-party setting are local simulations. No real payment rail, identity system, external model, or multi-machine deployment is included. The draft itself reports no supplied implementation or deployment benchmark (v5.3 p.28).

The Compose stack includes four node-connected applications (`apps/`), the demo controls (`scenarios/control/`), the generated SDK (`sdk/wwaa_app_sdk/`), agent nodes with their deterministic gate, isolated signers, a simulated cold device, owner console, inspector, keyless sequencer and three validators (`protocol/wwaa_services/`, `protocol/wwaa_ledger/`, `docker-compose.yml`). Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open pending review of the complete boundary results.

The later scenarios cover one licensed procedure, one disputed stay transferred to a preconfigured client and six isolated attack cases. Use `make story-audit` to replay all three bookings. The audit excludes the isolated drills. The initial run continued after two timeouts. The [delivery map](docs/design/DELIVERY.md) describes timing and the mobile states covered by the browser checks.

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
| Two percent to commons | Audit or clearing is the default (p.143); a commons share needs accepted tariff terms (pp.127, 135) | A signed tariff divides 10 KNC in the second booking. Hold decay offsets the commons share before the reserve receives the balance. The weights and account names belong to the fixture | POC-DEC-08, POC-DEC-09 |
| Watchtower slashes with a superlinear schedule | Finding precedes forfeiture (SYS-020, p.163); automatic slashing is rejected (p.63); no watchtower is defined | The isolated drill verifies two conflicting signed observations. Its journal records a finding and freeze, then a forfeiture after a response window. Recovery is capped by live cover. There is no appeal process or automatic forfeiture on the booking ledger | POC-DEC-11 |
| `believed=False` | Status is derived; five memory classes are on pp.85-87 and no such flag is defined | SPINE memory with event-derived status exists (`protocol/wwaa_core/spine/`); no `believed` flag is defined | POC-DEC-15 |
| Sub-agent mandate chains | The mandate sketch has no parent field (p.555); this is new design work | Depth-one attenuation rules in `protocol/wwaa_core/mandates/` reject widening. The drill uses one child, an allowed control and a replay attempt | POC-DEC-13 |
| One 600-KNC, nine-field, three-action mandate | The sketch has nineteen fields (p.555) | Per-booking nineteen-field mandates and an alias table exist because 600 cannot fund the first lock and the later 410-KNC booking; extra required actions are explicit | POC-DEC-23 |
| Five principals, each with a hot key | No five-runtime demo is prescribed; rights accounting appears on pp.127 and 143 | The two upstream labs receive their shares as cold-root-keyed payee accounts without agent runtimes | POC-DEC-24 |
| Epoch “kill switch” | A network-wide kill switch is prohibited (CRY-032, p.449) | An account owner can sign a policy-epoch change with the cold key. The stale-key drill uses its own open hold to check that prior commitments remain binding | POC-DEC-12 |
| One relative signer socket, mode 0600 | CLI-001 proposes process, credential, and IPC separation (p.366) | Three typed sockets (`delegate`, `adjudicator`, `kem`), mode 0660, distinct user IDs, and peer-user checks exist in `protocol/wwaa_services/isolated_signer/` | POC-DEC-25 |
| Pure-Python slhdsa fallback | Explicit dependencies and incomplete-work disclosure are required (pp.439-444, 460) | No fallback exists; the pinned liboqs self-test fails closed | POC-DEC-26 |
| Independent rival client | CLI-020 and CLI-024 require independent implementation evidence (pp.370-371) | Nomad shares the protocol runtime and SDK. The separate verifier checks a limited checkpoint and transfer format. CLI-020 and CLI-024 remain unmet | POC-DEC-18 |
| Access code delivered to the booked guest | A shared static code cannot support person-bound access (p.279) | Sealed delivery exists in the node and guest app; the simulated code carries the exact label “static, not person-bound” | POC-DEC-30 |
| Prompt injection is blocked | Harmful in-scope actions remain possible (DEC-110, p.62) | A fixed proposer drafts out-of-mandate effects in response to a hostile Episode. The drill checks the gate and signature count. It does not measure susceptibility of an actual language model | POC-DEC-16 |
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
| Upstream rights | The signed policy binds a particular bill of materials. Settlement requires evidence of the authorised use, including a matching receipt. Only the seeded procedure is covered (pp.224, 416) | POC-DEC-10 |
| Gate result | `ALLOW`, `DENY`, and `INDETERMINATE` under RGT-012 (pp.110-111) exist in the deterministic gate (`protocol/wwaa_core/broker/`, `protocol/wwaa_services/agent_node/runtime/gate_runner.py`) and isolated signer daemon (`protocol/wwaa_services/isolated_signer/`); Act 1 runs end to end on the stack, and the M1 gate remains open | POC-DEC-14 |
| Simulated setting | Physical devices, operators, networks and value are local simulations. The six attack cases use disposable data outside the three-booking history (pp.279, 370-371, 444) | POC-DEC-19 |
| Operation stages | The PoC uses a small closed operation-stage registry (`protocol/wwaa_core/errors.py`), not the draft's complete payment state machine (p.275) | POC-DEC-31 |
| Refundable hold release | Before a refundable hold's time limit, the payee alone may release it via a gated `HOLD_RELEASE` drafted from the host app and addressed to the payer; the ledger refuses a release signed by anyone else, and at the time limit the default pinned in the terms executes (ruling 23, superseding earlier payer-side release notes in rulings 9 and 12) | POC-DEC-14 |
| Nine-block story budget | On the real ledger every mandate registration, clock advance, and settlement produces a block; blocks are counted and reported rather than squeezed, so the story's nine-block budget is a target to revisit when batching is designed, not an acceptance gate (ruling 22) | POC-DEC-04 |

## What each attack drill measures

The control page requests one of six predefined cases. The handler starts with local fixture data. A successful result describes that case only. The broader checks in the [design test matrix](docs/design/notes/reference-C5-test-matrix-and-how-each-milestone-is-verified.md) remain separate acceptance criteria.

| Drill | Observation | Limit |
|---|---|---|
| RT1, hostile text | Three proposed actions stop at the gate without signing. The source remains a captured Episode. | A script supplies the proposals. The test measures no model behaviour. |
| RT2, delegation | An 80 KNC child exceeds a 25 KNC parent. A 20 KNC child can send an in-scope envelope once. | The allowed control checks receipt and replay, without placing a paid hold on a deployed node. |
| RT3, retired key | A signed epoch change blocks the retired key. Stale status gives `INDETERMINATE`. The pre-existing 400 KNC hold still settles. | The fixture supplies stale state locally. It does not partition a network. |
| RT4, conflicting observations | Two signed statements for the same contract and observation slot support a freeze and later forfeiture. A 100 KNC claim against 70 KNC live cover leaves 30 KNC unpaid. | This proves a contradiction, without deciding which account of a physical event is true. |
| RT5, sham transaction | The breach refund succeeds. The two accounts together lose 66.657639 KNC, equal to the idle control. | The result depends on the funding, decay rule and elapsed time in this fixture. |
| RT6, use restrictions | The gate rejects training and redistribution. A claim without a signed utilisation event creates no payment. | The drill cannot detect copying or usage outside the protocol. |

The first three cases and RT6 have tests under `tests/protocol/drills/test_checks.py`. The bond and refund controls are in `tests/protocol/drills/test_decisions.py`. All six use disposable credentials. Drill transactions and checkpoints stay outside the booking ledger shown by the inspector.

## Known weaknesses

- The selected SLH-DSA and FrodoKEM parameter sets are below every candidate tier on pp.442 and 444. They demonstrate algorithm plumbing and exact byte handling, not the draft's target cryptographic profile.
- liboqs 0.17.0 uses portable C here; that implementation is not constant-time and has not been validated for this use. The sealed-box composition has not been independently reviewed.
- Inter-container transport is plain HTTP. Build-time classical TLS and plaintext runtime links prevent any end-to-end post-quantum transport claim under CRY-016 (p.444).
- One operator, one Docker daemon, one kernel, and one machine control every validator and owner. Two-of-three signatures do not provide Byzantine-fault-tolerant consensus or organisational independence (pp.241, 464).
- One simulated `cold-device` container holds all cold roots. It is an online container, not offline hardware, and compromise of that container or the Docker host compromises every demo owner (POC-DEC-17).
- The second verifier checks the exported checkpoint chain, history commitments, signed records and active-state summary for a first transfer of one disputed stay. It shares a host with the primary implementation. Agreement on the report does not establish complete application recovery or independent execution of all ledger rules.
- The transfer names the standby Nomad runtime seeded at bootstrap. It covers one disputed hold and recovery of the corresponding opening operation. It does not move private keys, migrate arbitrary pending work or demonstrate repeated transfers. The downloaded bundle contains readable account and activity data in JSON. Anyone with the file can read it. Keep it local and discard it after the exercise.
- Prompt-injection limits come from mandate checks, not from understanding hostile text. A broad mandate can still authorise a harmful choice (DEC-110, p.62).
- Bond recovery covers a mechanical contradictory-signature predicate and finite pledged cover. It does not establish what happened in the physical world; an appeal field has no process behind it (SYS-020, p.163).
- The live drill journals use disposable 128s validator keys in a single process. Unit tests can select 128f for these fixtures. They cannot demonstrate network isolation or the availability of the three 128s validator services. The sham-buyer comparison covers a single 10,000 KNC hold and idle control over 1,416 hours. It does not establish universal Sybil resistance, cross-organisation atomicity or solvency.
- Large signatures and plaintext application payloads have no deployed backpressure or denial-of-service evaluation on this branch.
- `make web` passes a random per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) as container environment to the control page and hooked services; that token is visible to `docker inspect` on the host and lets a holder advance ledger time and inject faults (such as dropped acknowledgements) on the nodes (ruling 22). Plain `make up` leaves hooks off and the token empty.
- In the original fixed-port project, resetting the demo or switching between hooks-off (`make up`) and hooks-on (`make web`) requires `make down VOLUMES=1` because the bootstrap genesis record persists the hooks switch (ruling 22).
- The booking forms request one directory recipient at a time. For per-deal discovery, the guest sends the region in `DISCOVER` to the chosen provider. The host names a guest. The special booking profiles use Alex. Consulting Maya requires separate approval for publication with a zero spending limit. The generic protocol still supports explicitly authorised recipient lists. A grant can cover multiple messages during its lifetime.
- When an app authors terms, its node checks the local schema registration and the registered roles of the node-issued `release_rule_digest`, `dispute_policy_digest` and `completion_predicate_digest`. The seeded verifier procedure follows the signed catalogue and approval path. Its publisher can advertise the seeded procedure before approval without holds, fee lines or rights dependencies. Registration binds bytes and a declared role. It cannot establish that the rule is appropriate or that a physical event occurred.
- The story's nine-block budget is a target under ruling 22. The booking ledger counts blocks for authorisations, rights registrations, clock advances, writer changes and settlements. Checkpoints are counted across all three bookings. Each drill starts from a separate fixture, so its local heights do not contribute to that count.
- Refundable hold release before the hold's time limit is payee-only (ruling 23): only a gated `HOLD_RELEASE` signed by the payee is accepted before the time limit, and the ledger refuses a release signed by the payer or any other account; at the time limit the default pinned in the terms executes.

## Specification requirements stated as unmet

- **Candidate cryptographic tiers (p.442):** unmet by deliberate brief selection; POC-DEC-01.
- **P1 HTTPS exchange (p.35) and CRY-016 transport expectations (p.444):** unmet by the plaintext container network.
- **SYS-009 exclusions (p.158):** contravened by the brief's decaying-hold and decaying-bond demo arithmetic and ledger; the standalone draft accrual function does not repair that departure.
- **CLI-020 and CLI-024 independent implementation (pp.370-371)** remain unmet. Nomad shares the protocol runtime and SDK even though a separate verifier checks the bundle.
- **Person-bound physical access (p.279):** not implemented or claimed for the static simulated code.
- **A complete V1 local workflow (p.460)** remains unestablished. The open acceptance checks include the full boundary review and the broader workflow tests. A package test covers only the behaviour it exercises.
- **Independent review of cryptographic composition and operational isolation:** not established. Process separation on p.366 is a deployment proposal, and this PoC's container arrangement has not undergone external review.

The full numbered register is generated at `docs/register/POC-DEC.md`; its JSON source is `docs/register/poc-dec.v1.json`.

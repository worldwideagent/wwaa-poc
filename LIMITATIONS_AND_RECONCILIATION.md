# Limitations and reconciliation

## What this proof of concept is not

OpenStay is a local proof of concept from the publisher of the WWAA specification. It is not a reference implementation of WWAA, and it has no affiliation with Airbnb, Mozilla or NIST. It is not production-ready, has not been audited, and makes no quantum-safe claim. It must not be used to protect anything of value.

The [v5.6 checkout demo](docs/design/CHECKOUT-5.6.md) models a single choice and one authority for all three roles. It uses a disposable Ed25519 test key stored in its own database, outside the Compose signer. It cannot provide independent multi-owner guarantees, production key isolation, offline rights or funded recovery on a decaying asset. The existing Compose applications use their original ledger and signature profiles. The [migration notes](docs/design/MIGRATION-5.6.md) identify the v5.6 draft and public SDK used for comparison. The checkout has no supported cross-client import or external payment adapter.

KNC here is a non-redeemable fixture credit with no value. The lock, sensors, physical access, organisational boundaries, and multi-party setting are local simulations. No real payment rail, identity system or multi-machine deployment is included. The optional local model profile requires a separately installed model.

The Compose stack includes four node-connected applications (`apps/`), the demo controls (`scenarios/control/`), the generated SDK (`sdk/wwaa_app_sdk/`), agent nodes with their deterministic gate, isolated signers, a simulated cold device, owner console, inspector, keyless sequencer and three validators (`protocol/wwaa_services/`, `protocol/wwaa_ledger/`, `docker-compose.yml`). Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open pending review of the complete boundary results.

The later scenarios cover one licensed procedure, one disputed stay transferred to a preconfigured client and six isolated attack cases. Use `make story-audit` to replay all three bookings. The audit excludes the isolated drills. The initial run continued after two timeouts. The [delivery map](docs/design/DELIVERY.md) describes timing and the mobile states covered by the browser checks.

## Departures from the brief and the specification

The table compares the original Compose brief with the current v5.6 draft. Page numbers here refer to v5.6. The linked project decisions retain the earlier v5.3 page numbers and rationale. In particular, the treatment of decaying balances changed between editions.

| Original brief | WWAA v5.6 | Compose implementation | Historical decision |
|---|---|---|---|
| SLH-DSA-128s/128f and FrodoKEM | Fresh stateless authority uses SLH-DSA-SHAKE-256s by default with a 256f option (pp.457, 481–482). Session protection is separate (p.459) | The category-1 signatures and sealed box use the original fixture suites. Container HTTP is plaintext | POC-DEC-01, POC-DEC-02, POC-DEC-26 |
| A “PQ blockchain” with validators | Chapter 11 uses ordinary SQL and makes public chains optional (p.170). A checkpoint example appears on p.517 | SQLite double-entry journal (`protocol/wwaa_ledger/`), keyless sequencer, and three local SLH-DSA-SHAKE-128s validators providing two-of-three issuer finality exist and run in the compose stack; Act 1 runs end to end on the stack, and the M1 gate remains open | POC-DEC-04 |
| OmniRoot is a Merkle root of events | OmniRoot commits to visibility compartments (p.257). History has a separate root (p.517) | Cumulative `history_root` covers events. The PoC's `omniroot` covers selected ledger sub-state roots | POC-DEC-05 |
| Decision 183 and VOUCH-HOLD/1.1 | DEC-183 addresses a research finding (p.85). VOUCH-HOLD/1.1 now appears in Chapter 39 and Appendix BD | The brief's Decision 183 was a local accounting example. Its name cannot establish implementation of the published hold profile | POC-DEC-06 |
| Holds, bonds, and escrow decay | SYS-009 protects beneficiary amounts while indexed private backing bears carry (p.173). Chapter 39 separates claims, backing and restitution | The demo applies decay and a hold buffer. It does not prove every protected claim and cover floor through recovery | POC-DEC-07 |
| Closed-form index and integer shares | Chapter 39 specifies an iterated index, private shares and exact residuals (pp.494–499). SYS-011 is a legacy simple-accrual option (p.174) | Hourly booked amounts and reference epochs differ from the 60-second share model. `protocol/wwaa_core/accrual_spec.py` is tested separately | POC-DEC-32 |
| Two percent to commons | The tariff example allocates two percent to audit (p.142). Chapter 39 treats a Commons fee credit as a separate allocation (p.511) | A signed tariff divides 10 KNC in the second booking. Hold decay offsets the commons share before the reserve receives the balance. The weights and account names belong to the fixture | POC-DEC-08, POC-DEC-09 |
| Watchtower slashes with a superlinear schedule | SYS-020 requires a finding before forfeiture (p.178) | The isolated drill verifies two conflicting signed observations. Its journal records a finding and freeze, then a forfeiture after a response window. Recovery is capped by live cover. There is no appeal process. After an accepted report the booking ledger forfeits the frozen cover by itself when the response window ends | POC-DEC-11 |
| `believed=False` | Chapter 2 separates five memory classes and retrieval eligibility (p.100) | SPINE memory with event-derived status exists (`protocol/wwaa_core/spine/`); no `believed` flag is defined | POC-DEC-15 |
| Sub-agent mandate chains | The Appendix AI.1 mandate sketch contains no parent field (p.610) | Depth-one attenuation rules in `protocol/wwaa_core/mandates/` reject widening. The drill uses one child, an allowed control and a replay attempt | POC-DEC-13 |
| One 600-KNC, nine-field, three-action mandate | The Appendix AI.1 mandate sketch has nineteen fields (p.610) | Per-booking nineteen-field mandates and an alias table exist because 600 cannot fund the first lock and the later 410-KNC booking; extra required actions are explicit | POC-DEC-23 |
| Five principals, each with a hot key | Chapters 5 and 7 address publisher rights and royalty allocation | The two upstream labs receive their shares as cold-root-keyed payee accounts without agent runtimes | POC-DEC-24 |
| Epoch “kill switch” | CRY-032 requires scoped recovery authority (p.464) | An account owner can sign a policy-epoch change with the cold key. The stale-key drill uses its own open hold to check that prior commitments remain binding | POC-DEC-12 |
| One relative signer socket, mode 0600 | CLI-001 requires process, credential and IPC separation (p.381) | Three typed sockets (`delegate`, `adjudicator`, `kem`), mode 0660, distinct user IDs, and peer-user checks exist in `protocol/wwaa_services/isolated_signer/` | POC-DEC-25 |
| Pure-Python slhdsa fallback | CRY-001 through CRY-003 require explicit assurance scope, suites and dependencies (p.454) | No fallback exists; the pinned liboqs self-test fails closed | POC-DEC-26 |
| Independent rival client | CLI-020 and CLI-024 require independent implementation evidence (pp.385–386) | Nomad shares the protocol runtime and SDK. The separate verifier checks a limited checkpoint and transfer format. CLI-020 and CLI-024 remain unmet | POC-DEC-18 |
| Access code delivered to the booked guest | A shared static code cannot support person-bound access (p.294) | Sealed delivery exists in the node and guest app; the simulated code carries the exact label “static, not person-bound” | POC-DEC-30 |
| Prompt injection is blocked | Harmful in-scope actions remain possible (DEC-110, p.66) | A fixed proposer drafts out-of-mandate effects in response to a hostile Episode. The drill checks the gate and signature count. It does not measure susceptibility of an actual language model | POC-DEC-16 |
| KNC | The glossary gives KNC as a working name. The asset requires a specific issuer and scope (p.40) | Qualified, exponent-six, non-redeemable test credit (`knc:fixture:wwaa-poc`) exists in the arithmetic and ledger | POC-DEC-20 |
| Fast tests and demo each under sixty seconds | The release plan calls for measured service latency (p.475). The time target belongs to the brief | The target covers only the fast tier and a narrative on a running stack; builds and startup are separate. Scripted Act 1 has been timed (see the README); the sixty-second figure is not an accepted gate | POC-DEC-27 |
| One interactive dashboard on port 8080; Tailwind or React | Chapters 28 and 32 discuss the client boundary and authority | A GET-only inspector on 8080 (`protocol/wwaa_services/inspector/`), demo controls on 8084 (`scenarios/control/`), and server-rendered htmx pages exist and run in compose | POC-DEC-28 |
| Flat layout, root Dockerfile, bare host pytest | CLI-001 defines isolation requirements (p.381) | The three-plane layout, per-plane service images (`deploy/images/`), compose files (`deploy/`), and per-plane test containers govern | POC-DEC-29 |
| “wwaaa-client”, “conformance suite”, Mozilla review | Chapter 28 describes the WWAAA edge application | The brief's package name (`apps/wwaaa_client/`) remains an untrusted UI only; no profile, review relationship, or affiliation is claimed | POC-DEC-21, POC-DEC-22 |

## Further reconciliations

These entries cover design details that do not fit the plan's original departure rows.

| Topic | Decision and evidence state | Register |
|---|---|---|
| Tagged digests | Primary canonical JSON and tagged 64-byte SHAKE256 modules (`protocol/wwaa_core/canonical.py`, `protocol/wwaa_core/dst.py`) and independent verify-only primitives (`protocol/wwaa_verify2/`) exist (compare pp.456 and 631) | POC-DEC-03 |
| Upstream rights | The signed policy binds a particular bill of materials. Settlement requires evidence of the authorised use, including a matching receipt. Only the seeded procedure is covered (Chapters 5 and 7, Appendix Q) | POC-DEC-10 |
| Gate result | `ALLOW`, `DENY`, and `INDETERMINATE` under RGT-012 (p.125) exist in the deterministic gate (`protocol/wwaa_core/broker/`, `protocol/wwaa_services/agent_node/runtime/gate_runner.py`) and isolated signer daemon (`protocol/wwaa_services/isolated_signer/`); Act 1 runs end to end on the stack, and the M1 gate remains open | POC-DEC-14 |
| Simulated setting | Physical devices, operators, networks and value are local simulations. The six attack cases use disposable data outside the three-booking history (pp.294, 385–386 and 459) | POC-DEC-19 |
| Operation stages | The PoC uses a small closed operation-stage registry (`protocol/wwaa_core/errors.py`), with narrower coverage than the payment and recovery rules of Chapters 22 and 40 | POC-DEC-31 |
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

- A review on 23 December 2026 found four faults in the agent node's local records (`protocol/wwaa_services/agent_node/runtime/status.py`). None of them changes a balance in the ledger, and corrections are being prepared.
  - A stop right after a payment is confirmed can lose the `receipt.final` event and its history row. Two polls at the same moment can write both twice.
  - If the ledger's checkpoint cannot be fetched, the node can store checkpoint 0 as the final basis of a receipt and does not ask again.
  - If the buyer is also a royalty recipient of the same purchase, the node subtracts the royalty from the cost it shows. The ledger books the full price.
  - A stop between the event and its marker can emit `hold.updated` for one closure with two event numbers. An application has to compare the hold, not only the number.
- The selected SLH-DSA and FrodoKEM parameter sets exercise the Compose fixtures only. The draft's fresh authority and channel profiles require separate qualification (Chapters 36 and 38).
- liboqs 0.17.0 uses portable C here; that implementation is not constant-time and has not been validated for this use. The sealed-box composition has not been independently reviewed.
- Inter-container transport is plain HTTP. Build-time classical TLS and plaintext runtime links prevent any end-to-end post-quantum transport claim under CRY-016 (p.459).
- One operator, one Docker daemon, one kernel, and one machine control every validator and owner. Two-of-three signatures do not provide Byzantine-fault-tolerant consensus or organisational independence (Chapter 19 and p.517).
- One simulated `cold-device` container holds all cold roots. It is an online container, not offline hardware, and compromise of that container or the Docker host compromises every demo owner (POC-DEC-17).
- The second verifier checks the exported checkpoint chain, history commitments, signed records and active-state summary for a first transfer of one disputed stay. It shares a host with the primary implementation. Agreement on the report does not establish complete application recovery or independent execution of all ledger rules.
- The transfer names the standby Nomad runtime seeded at bootstrap. It covers one disputed hold and recovery of the corresponding opening operation. It does not move private keys, migrate arbitrary pending work or demonstrate repeated transfers. The downloaded bundle contains readable account and activity data in JSON. Anyone with the file can read it. Keep it local and discard it after the exercise.
- Prompt-injection limits come from mandate checks, not from understanding hostile text. A broad mandate can still authorise a harmful choice (DEC-110, p.66).
- Bond recovery covers a mechanical contradictory-signature predicate and finite pledged cover. It does not establish what happened in the physical world; an appeal field has no process behind it (SYS-020, p.178).
- The live drill journals use disposable 128s validator keys in a single process. Unit tests can select 128f for these fixtures. They cannot demonstrate network isolation or the availability of the three 128s validator services. The sham-buyer comparison covers a single 10,000 KNC hold and idle control over 1,416 hours. It does not establish universal Sybil resistance, cross-organisation atomicity or solvency.
- Large signatures and plaintext application payloads have no deployed backpressure or denial-of-service evaluation on this branch.
- `make web` passes a random per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) as container environment to the control page and hooked services; that token is visible to `docker inspect` on the host and lets a holder advance ledger time and inject faults (such as dropped acknowledgements) on the nodes (ruling 22). Plain `make up` leaves hooks off and the token empty.
- In the original fixed-port project, resetting the demo or switching between hooks-off (`make up`) and hooks-on (`make web`) requires `make down VOLUMES=1` because the bootstrap genesis record persists the hooks switch (ruling 22).
- The booking forms request one directory recipient at a time. For per-deal discovery, the guest sends the region in `DISCOVER` to the chosen provider. The host names a guest. The special booking profiles use Alex. Consulting Maya requires separate approval for publication with a zero spending limit. The generic protocol still supports explicitly authorised recipient lists. A grant can cover multiple messages during its lifetime.
- When an app authors terms, its node checks the local schema registration and the registered roles of the node-issued `release_rule_digest`, `dispute_policy_digest` and `completion_predicate_digest`. The seeded verifier procedure follows the signed catalogue and approval path. Its publisher can advertise the seeded procedure before approval without holds, fee lines or rights dependencies. Registration binds bytes and a declared role. It cannot establish that the rule is appropriate or that a physical event occurred.
- The story's nine-block budget is a target under ruling 22. The booking ledger counts blocks for authorisations, rights registrations, clock advances, writer changes and settlements. Checkpoints are counted across all three bookings. Each drill starts from a separate fixture, so its local heights do not contribute to that count.
- Refundable hold release before the hold's time limit is payee-only (ruling 23): only a gated `HOLD_RELEASE` signed by the payee is accepted before the time limit, and the ledger refuses a release signed by the payer or any other account; at the time limit the default pinned in the terms executes.

## Specification requirements stated as unmet

The [review section of the specification repository](https://github.com/worldwideagent/wwaa-spec#integration-review) holds two proposed shared requirements, CORE-102 on standing and CORE-103 on evidence and reliance. They are proposals. OpenStay does not claim either of them.

- **Commerce closure and replacement (Chapter 40).** The checkout has one local writer and fixed credits. Automatic replacement against independent order, inventory and payment owners would require enforceable refusal, complete evidence, recovery across all writers and current funding. A signed lookup cannot establish those conditions.
- **Indexed backing and protected claims (Chapter 39).** The Compose ledger lacks the complete share conservation, funded recovery horizons, restitution and fee-credit lifecycle of Appendices BC–BF. The checkout's fixed units do not exercise them.
- **Fresh cryptographic profiles (Chapters 36 and 38).** The Compose suites selected in POC-DEC-01 and the checkout's Ed25519 key do not establish those profiles.
- **P1 HTTPS exchange (p.39) and CRY-016 (p.459).** Local HTTP remains plaintext.
- **Independent implementation (CLI-020 and CLI-024, pp.385–386).** Nomad shares the protocol runtime and SDK even though a separate verifier checks its transfer bundle.
- **Person-bound physical access (p.294).** The simulated static code does not establish the guest's identity.
- **A complete V1 local workflow (p.475).** The full boundary review and broader workflow checks remain open. A package test covers only the behaviour it exercises.
- **Independent review of cryptographic composition and operational isolation.** The arrangement implementing process separation (CLI-001, p.381) has not undergone external review.

The full numbered register is generated at `docs/register/POC-DEC.md`; its JSON source is `docs/register/poc-dec.v1.json`.

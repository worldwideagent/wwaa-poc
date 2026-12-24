# POC-DEC reconciliation register

This file is generated from `docs/register/poc-dec.v1.json` by `make docs-register`. Edit the JSON source, regenerate this file, and run `make docs-check`.

Statuses describe this branch: **built** has implementation evidence, **planned** is future work, and **decided** records a design decision without claiming its implementation. Specification references are to the public draft WWAA v5.3 by page, unless an entry names a later edition.

## POC-DEC-01 — Category-1 SLH-DSA suites replace the specification's candidate tiers

- **Status:** built
- **Design brief:** Use SLH-DSA-SHAKE-128s for cold roots and checkpoint signatures, and 128f for hot keys.
- **Specification:** The candidate tiers use 256s, 256s together with ML-DSA-87, or ML-DSA-65 (v5.3 p.442, CRY-009); explicit suite identification is required (p.442; DEC-169 p.75).
- **Proof of concept:** The crypto module implements the brief's two category-1 suites with exact liboqs mechanism names and byte lengths.
- **Why:** These are the brief's chosen algorithms and keep the demonstration small enough to run locally; they are below every candidate tier in the draft.
- **Evidence:** protocol/wwaa_core/crypto_pq/__init__.py and tests/protocol/crypto/test_signatures.py

## POC-DEC-02 — FrodoKEM and ChaCha20-Poly1305 form a one-shot sealed box

- **Status:** built
- **Design brief:** Seal the access code with FrodoKEM-640-SHAKE, a SHAKE256 KDF, and an authenticated cipher.
- **Specification:** The draft names an admitted ML-KEM parameter set as an example, calls for sender authentication, and discusses transport requirements (v5.3 p.444, CRY-015 to CRY-018).
- **Proof of concept:** Each sealed delivery uses fresh FrodoKEM encapsulation, a SHAKE256 KDF and ChaCha20-Poly1305 with binding context. The sender signs an enclosing envelope.
- **Why:** This follows the brief with primitives available in pinned liboqs 0.17.0; the composition itself has had no independent review.
- **Evidence:** protocol/wwaa_services/agent_node/runtime/sealed.py, tests/protocol/crypto/test_sealed.py and tools/act1_audit.py

## POC-DEC-03 — Tagged 64-byte SHAKE256 digests identify objects

- **Status:** built
- **Design brief:** Use SHAKE256 for content identifiers and Merkle structures rather than a fixed-length hash.
- **Specification:** The draft requires explicit cryptographic suite and digest identification (v5.3 p.441, CRY-004; DEC-166 p.75) and gives Merkle framing (pp.94 and 485).
- **Proof of concept:** The independent verifier and primary core modules implement the frozen tagged 64-byte digest rules; independent Merkle verification and primary strict canonical JSON also exist.
- **Why:** A registered tag and explicit output length make object domains unambiguous in this PoC.
- **Evidence:** protocol/wwaa_core/canonical.py, protocol/wwaa_core/dst.py, protocol/wwaa_verify2/digest.py, tests/protocol/contracts/, and tests/verify2/test_digest.py

## POC-DEC-04 — A SQL journal and signed checkpoint blocks replace a native chain

- **Status:** built
- **Design brief:** Build a post-quantum blockchain with three validators and two-of-three finalisation.
- **Specification:** P0/P1 need no native chain (v5.3 p.71), the reference clearing design uses an ordinary SQL ledger (p.155), and a checkpoint sketch appears on p.464; common administrative control is discussed on p.241.
- **Proof of concept:** A SQLite double-entry journal is the book of record, with hash-linked checkpoint blocks signed by three local SLH-DSA-SHAKE-128s validator processes and issuer finality at two signatures. Act 1 runs end to end on the stack, scripted and by hand, and the M1 acceptance gate remains open.
- **Why:** The blocks demonstrate batching and checkpoint verification without claiming a public or Byzantine-fault-tolerant network.
- **Evidence:** protocol/wwaa_ledger/, protocol/wwaa_services/ledger_node/, tests/protocol/journal/, tests/protocol/ledger_service/ and make audit (offline replay)

## POC-DEC-05 — History and OmniRoot commitments have distinct PoC roles

- **Status:** built
- **Design brief:** Make OmniRoot the Merkle root of exchange and clearing events.
- **Specification:** OmniRoot commits to visibility compartments (v5.3 p.242), while the checkpoint sketch separately names history root and size (p.464).
- **Proof of concept:** The cumulative history_root covers events; omniroot borrows the p.242 encoding over ledger sub-state roots selected by the PoC, not actual visibility compartments.
- **Why:** Keeping two roots preserves the event history commitment while acknowledging that the draft's OmniRoot term has a different meaning.
- **Evidence:** protocol/wwaa_ledger/checkpoint.py, tests/protocol/chain/, and protocol/wwaa_verify2/merkle.py

## POC-DEC-06 — Demurrage and hold names are labelled PoC extensions

- **Status:** built
- **Design brief:** Treat Decision 183, VOUCH-HOLD/1.1, and Q64.64 demurrage as WWAA mechanisms.
- **Specification:** The decision register ends at DEC-182 (v5.3 p.77); SYS-011 gives the draft's accrual rule (p.159), and its fixtures appear on p.526; those brief names are absent.
- **Proof of concept:** The Q64.64 module is explicitly a PoC extension, while the draft's accrual function is separate and has standalone fixture tests.
- **Why:** Separate modules prevent the brief's arithmetic from being mistaken for a v5.3 requirement.
- **Evidence:** protocol/wwaa_core/demurrage_q64.py, protocol/wwaa_core/accrual_spec.py, and tests/protocol/money/test_accrual_spec.py

## POC-DEC-07 — The demo decays holds, bonds, and liens and funds a hold's carry in advance

- **Status:** built
- **Design brief:** Apply demurrage to private balances, escrow-like holds, bonds, and carry liens.
- **Specification:** In v5.3, SYS-009 excluded customer escrow, disputed funds, beneficiary payables, and warranty or circularity reserves from its accrual rule (v5.3 p.158; fixtures p.526). Since v5.5 (v5.6 p.87, p.173) it protects the amounts instead: beneficiary amounts, refunds, earned prices and warranty or circularity claims must not be shaved for carrying costs, but under VOUCH-COMMONS-DECAY/1.0 their private backing follows the common index, and VOUCH-HOLD/1.1 separately funds carry and restitution through the admitted horizon (v5.6 p.173).
- **Proof of concept:** Hold, bond and lien balances decay as the brief asks. At opening the payer funds the carry of a hold up to its time limit plus the claim window of the terms (HLD-017, v5.6 p.505), and the seller's lien funds the restitution for the same time. This contravenes the v5.3 text. It follows the principle of the v5.6 text with these gaps: the cover of a bond decays without funded carry; no operation pays a claim that is still open after a coverage breach; without a proven fault the seller's lien is then released although HLD-020 (v5.6 p.505) asks to retain encumbrances; and a hold has a single funding lot, the payer's, so restitution by lot (HLD-010, v5.6 p.503) is not shown for mixed funding. If the seller's fault is named for only a part of a hold, rounding can leave the payer one unit short for each such disposition; the seller keeps it, which departs from HLD-007, HLD-010 and HLD-012 (v5.6 pp.502-503). Only the payee's own signature establishes its fault, because no operation writes an adjudication of a hold. Time limit plus claim window is at most 8,760 hours, which is a bound of the demo. A separate function implements the v5.3 accrual rule.
- **Why:** The brief asked for decaying holds before v5.6 was published. The carry buffer and the lien demonstrate its finite-cover scenario. They are local rules and not an implementation of VOUCH-HOLD/1.1.
- **Evidence:** protocol/wwaa_core/demurrage_q64.py, protocol/wwaa_ledger/ and tests/protocol/money/

## POC-DEC-08 — A commons share needs accepted tariff terms

- **Status:** built
- **Design brief:** Route two percent automatically to a commons reserve.
- **Specification:** The proposed split assigns two percent to audit or clearing by default (v5.3 pp.127 and 143), and a commons share requires separate tariff acceptance (p.135; DEC-10 p.49).
- **Proof of concept:** A signed royalty policy must match the accepted tariff. The pinned terms identify that policy. Hold decay reduces the commons reserve posting.
- **Why:** A fixture label alone must not create an obligation that the parties did not accept.
- **Evidence:** protocol/wwaa_services/ledger_node/rights.py and tests/protocol/ledger_service/test_act2_royalty.py

## POC-DEC-09 — The 70/28/2 fee split is illustrative policy data

- **Status:** built
- **Design brief:** Treat 70/28/2 as the WWAA revenue split and charge it once without cascading.
- **Specification:** The draft presents 70/28/2 as a proposed policy template (v5.3 p.127), with funded-pool and utilization conditions (CORE-20 p.40).
- **Proof of concept:** The illustrative ten-KNC settlement applies the accepted 70/28/2 split. Largest-remainder allocation divides the 28 percent pool in a 60/40 ratio for the two upstream payees.
- **Why:** Keeping weights outside the algorithm makes clear that they are scenario terms, not protocol constants.
- **Evidence:** protocol/wwaa_core/vouch/royalty.py and tests/protocol/ledger_service/test_act2_royalty.py

## POC-DEC-10 — The 60/40 upstream split requires accepted BOM-bound terms

- **Status:** built
- **Design brief:** Pay upstream contributors sixty and forty percent by following lineage or citation edges.
- **Specification:** The draft ties rights to accepted terms and use evidence (v5.3 pp.224 and 416; RGT-008 p.108); the brief's 60/40 weights are not a v5.3 rule.
- **Proof of concept:** The signed policy binds the bill of materials. A consultation needs a signed utilisation event and a matching use receipt. Citing a dependency alone cannot trigger a fee.
- **Why:** Consent and an actual funded use must precede any royalty allocation.
- **Evidence:** protocol/wwaa_services/ledger_node/rights.py and tests/protocol/ledger_service/test_act2_royalty.py

## POC-DEC-11 — Bond recovery follows a recorded finding, not watchtower fiat

- **Status:** built
- **Design brief:** Let a watchtower automatically slash a counterparty using a superlinear schedule.
- **Specification:** The draft has no watchtower, rejects immediate slashing (v5.3 DEC-114 and DEC-118 p.63), requires decision authority and a response path (SYS-020 and SYS-021 p.163), and limits recovery to accepted responsibility scope (p.591).
- **Proof of concept:** An isolated drill verifies two signed bodies for the same observation slot, records a finding and freezes live cover. A second checkpoint applies the capped forfeiture after the response window. No drill can debit a narrative account.
- **Why:** A mechanical equivocation predicate is narrower than a physical-world judgement and keeps the sequence of evidence, finding, and posting explicit.
- **Evidence:** protocol/wwaa_services/watchtower/, protocol/wwaa_services/drills/decisions.py and tests/protocol/drills/test_decisions.py

## POC-DEC-12 — Epoch bumps are owner-scoped policy changes

- **Status:** built
- **Design brief:** Provide an epoch kill switch for a leaked hot key.
- **Specification:** Policy epoch comparison is owner-scoped (v5.3 p.447, CRY-026), and a network-wide kill switch is prohibited (p.449, CRY-032 to CRY-034).
- **Proof of concept:** The owner replaces the working key of one account from the console. The cold key signs a monotonic change with the new key set. The replaced key loses its authority while the earlier hold remains binding. A separate drill exercises an unavailable current policy check.
- **Why:** Revoking one owner's delegate authority must not interrupt unrelated owners or erase existing liabilities.
- **Evidence:** tests/protocol/node/test_key_change.py, tests/protocol/ledger_service/test_act3_rebind.py and tests/protocol/drills/test_checks.py

## POC-DEC-13 — Attenuated child mandates are an extension

- **Status:** built
- **Design brief:** Let a sub-agent receive only a narrower budget, expiry, action set, and counterparty set.
- **Specification:** The nineteen-field mandate sketch has no parent field (v5.3 p.555); rights attenuation vocabulary is related but does not supply this chain (RGT-005 p.109).
- **Proof of concept:** Depth-one mandates may narrow the parent scope. The drill checks that a widened child cannot obtain a signing authorisation and that replay of a valid narrower child fails.
- **Why:** The red-team scenario needs explicit delegation limits, and the extension must be visible as new PoC design work.
- **Evidence:** protocol/wwaa_core/mandates/ and tests/protocol/drills/test_checks.py

## POC-DEC-14 — The deterministic gate has three outcomes

- **Status:** built
- **Design brief:** Verify drafts against a mandate and active epoch, returning ALLOW, DENY, or INDETERMINATE.
- **Specification:** The three-state result is borrowed from RGT-012 (v5.3 pp.110-111); process separation is a proposed qualification in CLI-001 and CLI-003 (p.366), not a completed profile here.
- **Proof of concept:** The deterministic gate and isolated signer daemon exist and run in the compose stack so only ALLOW reaches the signer and uncertainty stops execution. Act 1 runs end to end on the stack, and the M1 acceptance gate remains open.
- **Why:** An explicit unknown state avoids turning missing policy or watermark evidence into permission.
- **Evidence:** protocol/wwaa_core/broker/, protocol/wwaa_services/agent_node/runtime/gate_runner.py, protocol/wwaa_services/isolated_signer/, tests/protocol/gate/, and tests/protocol/signer/

## POC-DEC-15 — Five memory classes use derived status and governed promotion

- **Status:** built
- **Design brief:** Use State, Procedures, Invariants, Notes, and Episodes, marking inbound records believed=false.
- **Specification:** The five classes and adjudicator-only promotion appear on v5.3 pp.85-87; Private, Mesh, and Public-advisory compartments are distinct (p.329), and the draft has no believed flag (p.47).
- **Proof of concept:** The SPINE store derives status from events over immutable revisions. The seeded procedure enters through Episodes. Promotion requires validation, cold-root approval and an adjudicator signature.
- **Why:** Derived status and separate visibility terms avoid inventing a boolean the draft does not define.
- **Evidence:** protocol/wwaa_core/spine/, tests/protocol/spine/ and tests/protocol/node/test_m2_promotion.py

## POC-DEC-16 — Mandates bound prompt-injection effects but do not solve injection

- **Status:** built
- **Design brief:** Show injected text being blocked by the agent pipeline.
- **Specification:** The draft separates proposal from authorisation (v5.3 p.366) and explicitly leaves harmful in-scope actions possible (DEC-110 p.62).
- **Proof of concept:** The injection drill tests a fixed proposal for 500 KNC and related variants. The gate rejects them without issuing a signing authorisation. An attractive but harmful choice inside a broad mandate remains possible.
- **Why:** The demonstration tests policy enforcement on typed drafts, not the proposer's judgement or language-model behaviour.
- **Evidence:** protocol/wwaa_services/drills/checks.py and tests/protocol/drills/test_checks.py

## POC-DEC-17 — Key holders are isolated processes on one shared host

- **Status:** built
- **Design brief:** Keep proposers and signing keys in separate processes, with signers reachable only over Unix sockets.
- **Specification:** CLI-001 proposes process, credential, and IPC separation (v5.3 p.366); browser trust boundaries are discussed on p.330.
- **Proof of concept:** Separate node, signer, and cold-device containers exist and run in compose; they still share one Docker daemon, kernel, and operator, with no hardware key store or qualified isolation boundary.
- **Why:** Process and filesystem separation is inspectable in a local demo, but it does not remove common administrative control.
- **Evidence:** deploy/compose.protocol.yml, deploy/images/, make smoke, and make images-check; the M1 gate remains open

## POC-DEC-18 — The rival app demonstrates portability, not runtime independence

- **Status:** built
- **Design brief:** Move a live operation to an independent rival client and prove interoperability.
- **Specification:** CLI-020 and CLI-024 require independent implementation evidence rather than a reader alone (v5.3 pp.370-371).
- **Proof of concept:** Nomad shares the SDK and node implementation. A separate standard-library verifier checks the checkpoint chain and one disputed-stay export. The two canonical reports must agree before restoration. CLI-020 and CLI-024 remain unmet.
- **Why:** Separate application code can demonstrate export, writer fencing, and rebind while leaving the independent-runtime requirements unmet.
- **Evidence:** protocol/wwaa_services/agent_node/runtime/transfer.py, protocol/wwaa_verify2/bundle.py, tests/verify2/test_checkpoints.py and tests/verify2/test_import.py

## POC-DEC-19 — Devices, sensors, networking, and value are simulations

- **Status:** decided
- **Design brief:** Demonstrate a lock, telemetry sensors, a cold device, a mesh, and KNC balances.
- **Specification:** The hospitality composition is illustrative and static access codes are not person-bound (v5.3 p.279); migration is described on pp.370-371 and transport requirements on p.444.
- **Proof of concept:** The physical devices, accounts, operators and multi-party setting are simulated on one Docker host. The six drills use isolated fixtures.
- **Why:** Local simulations make the workflows repeatable without claiming physical evidence, independent operators, or real value transfer.
- **Evidence:** docker-compose.yml, scenarios/narrative/ and protocol/wwaa_services/drills/

## POC-DEC-20 — KNC is a qualified non-redeemable fixture credit

- **Status:** built
- **Design brief:** Use KNC for all balances, holds, bonds, and fees.
- **Specification:** KNC is a working name with no established issuance, reserve, or exchange listing (v5.3 pp.25 and 586); asset identity needs more than a ticker (DEC-03 p.48).
- **Proof of concept:** Integer arithmetic uses asset knc:fixture:wwaa-poc with exponent six; the credit has no redemption or external value.
- **Why:** A qualified fixture identifier and integer units prevent confusion with an issued asset and avoid floating-point money arithmetic.
- **Evidence:** protocol/wwaa_core/demurrage_q64.py and tests/protocol/money/

## POC-DEC-21 — Brief names imply no WWAAA profile or third-party relationship

- **Status:** built
- **Design brief:** Call the guest app wwaaa-client, describe a conformance suite, and invite Mozilla review.
- **Specification:** WWAAA names the draft's own edge application (v5.3 pp.326 and 366), and vendor examples carry no commitment (p.30); KNC naming is discussed on p.586.
- **Proof of concept:** The brief's package name is retained for the untrusted guest UI (`apps/wwaaa_client/`) only; no WWAAA profile, review relationship, or affiliation is claimed, and the README carries the no-affiliation statement.
- **Why:** Retaining a work-package name must not imply that the application implements the draft's named profile or has outside support.
- **Evidence:** README.md and tools/docs_check.py

## POC-DEC-22 — Evidence labels replace reference-implementation status

- **Status:** built
- **Design brief:** Present the result as a reference proof of concept with a passing conformance suite.
- **Specification:** CORE-76 distinguishes supplied intent, draft design, measured results, and other evidence (v5.3 p.73); release stages appear on p.460 and the draft reports no supplied implementation benchmark (p.28).
- **Proof of concept:** Documents label each capability as existing or planned and cite local tests; the target remains selected V1 ideas with partial V3 and V5 slices.
- **Why:** A green repository check is evidence about this PoC only, and planned behaviour must remain visually distinct from current behaviour.
- **Evidence:** README.md, LIMITATIONS_AND_RECONCILIATION.md, SECURITY.md, and tools/docs_check.py

## POC-DEC-23 — Each booking receives its own nineteen-field mandate

- **Status:** built
- **Design brief:** Use one 600-KNC mandate with nine fields and three actions across the story.
- **Specification:** The mandate record is a nineteen-field sketch (v5.3 p.555), not a completed wire profile.
- **Proof of concept:** Each booking has its own mandate. The third permits a dispute and export. A post-transfer mandate can continue the existing budget authority without refreshing the spent amount.
- **Why:** The original 600-KNC cap cannot fund the first lock and the later 410-KNC booking, and the story needs explicitly listed actions.
- **Evidence:** protocol/wwaa_core/mandates/, tests/protocol/node/test_r11_act1_app_shapes.py and tests/protocol/ledger_service/test_act3_rebind.py

## POC-DEC-24 — Upstream labs are payee accounts without agent runtimes

- **Status:** built
- **Design brief:** Give each of five principals a cold root and short-lived hot key.
- **Specification:** No five-principal demo topology is prescribed; funded rights and payee accounting are discussed on v5.3 pp.127 and 143.
- **Proof of concept:** The two upstream labs receive settlement credits in seeded accounts with cold roots. Neither runs an agent or hot delegate.
- **Why:** The scenario needs their accounting and consent, not two additional interactive owners.
- **Evidence:** protocol/wwaa_services/bootstrap/ and tests/protocol/ledger_service/test_act2_royalty.py

## POC-DEC-25 — Three typed signer sockets replace one brief socket

- **Status:** built
- **Design brief:** Expose one signer socket at a relative path with mode 0600.
- **Specification:** CLI-001 proposes process, credential, and IPC separation without fixing this layout (v5.3 p.366).
- **Proof of concept:** Delegate, adjudicator, and KEM sockets run on a named volume with mode 0660, distinct user IDs, and peer-user checks.
- **Why:** Typed sockets and peer checks separate key purposes while allowing the node and signer to run under different identities.
- **Evidence:** protocol/wwaa_services/isolated_signer/, deploy/compose.protocol.yml, and tests/protocol/signer/

## POC-DEC-26 — liboqs is mandatory and there is no fallback implementation

- **Status:** built
- **Design brief:** Permit a pure-Python slhdsa fallback if liboqs is unavailable.
- **Specification:** The draft calls for explicit suites and incomplete-dependency disclosure (v5.3 pp.439-444 and p.460); it does not require this fallback.
- **Proof of concept:** The current self-test requires pinned liboqs mechanisms and exact sizes and fails closed; no alternative signature backend exists.
- **Why:** A second unreviewed backend would enlarge the demonstration and could silently change the bytes or timing being tested.
- **Evidence:** protocol/wwaa_core/crypto_pq/selftest.py, deploy/base/selftest_oqs.py, and tests/protocol/crypto/test_selftest_and_hygiene.py

## POC-DEC-27 — The sixty-second target excludes builds and stack startup

- **Status:** decided
- **Design brief:** Run the fast tests and full demonstration offline, each in under sixty seconds.
- **Specification:** The draft asks for measured scope and unresolved results to be reported (v5.3 p.438) and supplies no implementation benchmark (p.28).
- **Proof of concept:** The target applies to the fast tier and the narrative on a ready stack. Report image builds, startup, verification and stack tests separately.
- **Why:** Act 1 took 39 s and 142 s on 18 December 2026. On 19 December the isolated demo took 118.91 s to start, 76.98 s for the story and 18.05 s for verification. The fast tier took 563.76 s. Both missed the target.
- **Evidence:** README.md and docs/design/TEST-TIERS.md record the measurements. Use make demo and make test for separate runs. Four-act timing remains open.

## POC-DEC-28 — A read-only inspector and separate control page replace one dashboard

- **Status:** built
- **Design brief:** Put the story and attack controls on one Tailwind or React dashboard at port 8080.
- **Specification:** No specific frontend framework or port is required; approval and rendering trust boundaries are discussed on v5.3 pp.330 and 368.
- **Proof of concept:** The GET-only inspector and demo controls have separate origins. The original project uses 8080 and 8084. Managed projects allocate free local ports. The mobile check covers Act 1 and the full four-act review remains planned for M5.
- **Why:** Separating reads from mutations narrows the inspector's authority, and the vendored htmx approach avoids a Node toolchain and external browser requests.
- **Evidence:** protocol/wwaa_services/inspector/, scenarios/control/, tests/protocol/inspector/, tests/scenarios/control/ and docs/design/ACT1-MOBILE.md

## POC-DEC-29 — Per-plane distributions replace the flat layout and host test run

- **Status:** built
- **Design brief:** Use a flat repository, one root Dockerfile and compose file, and bare host pytest.
- **Specification:** The draft leaves deployment process separation to implementations (v5.3 p.366); no repository layout is prescribed.
- **Proof of concept:** The protocol, bridge, application, and harness trees follow the approved plan; four applications, the SDK, the protocol services, per-plane images, and compose files exist. Act 1 runs end to end on the stack and the M1 gate remains open; later milestones remain in progress.
- **Why:** Separate distributions make imports and installed capabilities inspectable and keep application tests away from protocol code.
- **Evidence:** Makefile, deploy/base/Dockerfile, deploy/images/, docker-compose.yml, sdk/wwaa_app_sdk/, apps/, protocol/, scenarios/, and tools/wp_check.py

## POC-DEC-30 — A static access code is not person-bound access

- **Status:** built
- **Design brief:** Seal a keypad code to the booked guest and present it as access for that person.
- **Specification:** A shared static code cannot support a person-bound access claim (v5.3 p.279).
- **Proof of concept:** The host sends a sealed code to the guest. The simulated lock uses a shared code labelled 'static, not person-bound'. It cannot identify a person.
- **Why:** Encrypting a shared string for a recipient does not establish who later presents it at a physical lock.
- **Evidence:** protocol/wwaa_services/agent_node/runtime/sealed.py, scenarios/narrative/act1.json and tools/act1_audit.py

## POC-DEC-31 — PoC operation stages do not reproduce the draft's payment states

- **Status:** built
- **Design brief:** Use SETTLED and REFUNDED_BREACH as the visible clearing outcomes.
- **Specification:** The draft distinguishes states including CAPTURE_PENDING, CAPTURED, and UNKNOWN (v5.3 p.275); the PoC also uses its frozen generic operation-stage registry.
- **Proof of concept:** The operation-stage registry retains the brief's outcome labels for the demo and maps reconciliation explicitly rather than claiming the draft's complete state machine.
- **Why:** The scenario needs a small closed vocabulary, but its labels must not be mistaken for full v5.3 payment semantics.
- **Evidence:** protocol/wwaa_core/errors.py and tests/protocol/contracts/

## POC-DEC-32 — An iterated index and anchored integers replace closed-form shares

- **Status:** built
- **Design brief:** Store integer decay shares and evaluate a closed-form Q64.64 index.
- **Specification:** The brief's representation is not the SYS-011 accrual design (v5.3 pp.158-159); exact fixture behaviour is discussed on p.526.
- **Proof of concept:** The implemented index iterates one pinned multiply-and-floor step per hourly epoch, and accounts store booked amount plus reference epoch; golden numbers freeze the results.
- **Why:** Repeated rounding is path-dependent, and literal shares can leave a hold one micro-unit short; the explicit representation matches the scenario arithmetic.
- **Evidence:** protocol/wwaa_core/demurrage_q64.py, tools/golden_numbers.py, tests/fixtures/contract/golden_numbers.json, and tests/protocol/money/test_demurrage.py

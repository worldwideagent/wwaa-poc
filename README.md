# wwaa-poc

wwaa-poc is an independent, unofficial proof of concept of ideas from the public draft WWAA v5.3 specification, built entirely in local Docker containers with Python 3.12. It explores selected memory, signed-exchange, and clearing ideas, and it is under construction. It is not reviewed or endorsed by the specification's publisher and has no affiliation with Airbnb, Mozilla or NIST.

## Status

“Exists” means the named files and tests are on this branch. “Planned” describes later work, not a feature available in a container today. Milestone labels assign scope from `docs/design/PLAN.md`; they do not say that a milestone gate has passed.

**Status note (18 December 2026).** The table below predates the latest work. The tree now also contains the agent node, isolated signer, ledger sequencer and validators, cold device, owner console and inspector services, the generated SDK (`sdk/wwaa_app_sdk/`) and the compose files under `deploy/`; the applications have SDK adapters tested against a recorded stub node. These pass their package tests (`make wp WP=<package>`) but have not yet been verified together as a running stack (milestone M1). They are unreviewed work in progress beyond the design reviews in `docs/design/reviews/`, are not covered by the claims in `SECURITY.md`, and must not hold anything of value.

| Milestone | State | Scope |
|---|---|---|
| M0 | Exists | Repository skeleton, base-image recipe, pinned dependencies, and liboqs start-up self-test |
| M0 | Exists | SLH-DSA and FrodoKEM primitives, sealed-box primitive, benchmark, and crypto tests |
| M0 | Exists | Independent verify-only JCS, digest, Merkle, report, and SLH-DSA verification primitives with NIST known-answer vectors |
| M0 | Exists | Integer demurrage, hold, dispute, bond, and royalty arithmetic with golden numbers and property tests |
| M0 | Exists | Core record types, canonical JSON, digest tags, closed registries, wire schemas, and signer and ledger contracts described in `docs/design/CONTRACTS.md` |
| M0 | Exists | Static plane-map, dependency, import, AST, vocabulary, and htmx checks with canaries and `BOUNDARIES.md` |
| M0 | Exists | Immutable story fixtures and the exact scenario-string checker |
| M1 | Exists, standalone | OpenStay Host server-rendered screens on built-in sample data; no node connection |
| M2 | Exists, standalone | Turnover Oracle predicate and publisher screens on built-in sample data; no node connection |
| M3 | Exists, standalone | Nomad application screens on built-in sample data; no node connection or real bundle import |
| M1 | Exists, standalone | Demo control page with an in-memory control port and fixture outcomes |
| M5 | Exists | Reviewer documents, generated reconciliation register, and documentation checker |
| M0 | Planned | Compose topology and executable Act 1 acceptance fixture |
| M1 | Planned | Node-connected Act 1: guest app, owner approval, gate, signer, memory, sealed delivery, journal, checkpoint blocks, and lost-acknowledgement recovery |
| M2 | Planned | Node-connected Act 2: module publication, governed promotion, SPINE-BOM rights binding, and illustrative fee settlement |
| M3 | Planned | Node-connected Act 3: active-state export, writer fence, rebind, and import with two real verification reports |
| M4 | Planned | Act 4 attacks against the protocol stack, epoch change, evidence record, and bond recovery |
| M5 | Planned | Whole-story timing, mobile and honesty audits, and optional LAN and Ollama profiles |

## Run what exists today

The base images need Docker. `make base` builds all five base images and uses the network for the pinned source and package downloads; later commands use the local images without network access.

- `make smoke` runs the liboqs self-test and checks that the app base image contains no protocol crypto material.
- `make bench` measures the real primitives in `wwaa-poc/protocol-base:local`; it does not start the application stack.
- `make wp WP=P1` checks the crypto package in a read-only, network-less test container.
- `make wp WP=Y1` checks the independent verifier and its known-answer vectors.
- `make wp WP=MONEY` checks the money arithmetic and frozen golden numbers.
- `make wp WP=DOCS` checks this package's ownership, lint, and fixture tests.
- `make wp WP=0B`, `make wp WP=0C`, `make wp WP=A1`, `make wp WP=A3`, `make wp WP=A4`, `make wp WP=CTRL`, and `make wp WP=FIX` check the other newly merged packages.
- `make vectors-check` checks the vendored vector subset with the host-side standard-library tool.
- `make golden-check` regenerates and compares the money fixtures on the host.
- `make contracts-check` checks generated schema mirrors for drift.
- `make boundaries-static` runs the static boundary checks and planted canaries.
- `make strings-check` checks the exact scenario strings.
- `make docs-check` checks the real documents and generated register on the host. This host-side command is separate from the DOCS container tests.

There is no node-connected application or ledger stack to open in a browser. The three applications and demo control page currently run on built-in sample data and are not yet connected to a node.

## Measured primitive numbers

These are one development machine's results: Intel Core i5-8259U, portable C build of liboqs 0.17.0, five runs per operation. They are primitive timings, not story or stack timings. Reproduce them with `make bench`; the benchmark prints the machine, library version, operation sizes, and timing distribution.

| Operation | Median or observed range | Exact size |
|---|---:|---:|
| SLH-DSA-SHAKE-128s sign | about 1.35–1.42 s | signature 7,856 bytes |
| Three 128s signers at once, until two have signed | about 1.9–2.2 s | — |
| SLH-DSA-SHAKE-128f sign | about 60 ms | signature 17,088 bytes |
| 128s verification | about 1.3 ms | — |
| 128f verification | about 3.5 ms | — |
| FrodoKEM-640-SHAKE key generation, encapsulation, decapsulation | about 2 ms each | public key 9,616 bytes; ciphertext 9,752 bytes; shared secret 16 bytes |

No whole-test, startup, or four-act timing has been measured on this branch. The planned sixty-second target applies only to the fast test tier and the narrative on an already running stack, not builds or startup (POC-DEC-27).

## Code planes and the one bridge

The domain-agnostic `protocol/` plane owns keys, canonical forms, envelopes, memory, and clearing arithmetic. Three server-rendered applications under `apps/` and the demo control under `scenarios/` currently use in-memory sample data; the story fixtures also live under `scenarios/`. Node-connected applications will reach the owner's node only through its Local Agent API, using `sdk/wwaa_app_sdk` (planned). They will not import protocol code or perform key, digest, signature, or money operations. See `ARCHITECTURE.md` for the control flow and custody model.

## How this project is built

Work packages are authored by several AI coding agents from written briefs, each in its own git worktree with a fixed file-ownership list. An orchestrating agent reviews each result and requires its containerised done-check before merging it. Milestone reviews and the checks themselves are part of the evidence; authorship by an agent is not a substitute for either.

## Licence and documents

Project code is Apache-2.0; see `LICENSE`. The draft specification states no licence, so this repository cites it by page rather than copying its prose.

Third-party material, not covered by the Apache-2.0 licence:

- htmx 2.0.11 (0BSD): `third_party/htmx/htmx.min.js` and its byte-identical copies in the `static/vendor/` folder of each application and of `scenarios/control/`; see `third_party/htmx/README.md`.
- A subset of the NIST ACVP-Server v1.1.0.42 FIPS 205 signature-verification vectors and published NIST SHAKE256 (FIPS 202) vectors in `protocol/schemas/vectors/`: US Government works, public domain in the United States (17 U.S.C. 105). Provenance and hashes are in `protocol/schemas/vectors/SOURCES.json`.
- Example cases from IETF RFC 8785 in `protocol/schemas/vectors/jcs.v1.json`, marked per case; see the RFC for its copyright notice.

- `ARCHITECTURE.md`: planes, control flow, deployment, custody, ledger, memory, and money.
- `LIMITATIONS_AND_RECONCILIATION.md`: departures, weaknesses, and unmet requirements.
- `SECURITY.md`: threat model, current test evidence, and planned checks.
- `docs/register/POC-DEC.md`: generated decision register; edit `docs/register/poc-dec.v1.json` instead.
- `docs/design/PLAN.md` and `docs/design/RULINGS.md`: approved design and binding conventions.
- `BOUNDARIES.md`: existing static plane checks and the planned runtime boundary gates.

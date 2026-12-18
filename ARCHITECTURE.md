# Architecture

This document distinguishes code on the current branch from the approved design. Page references are to the public draft WWAA v5.3; the control flow and container arrangement are PoC design choices following the separation proposed on p.366.

## Module map — exists (M0, partial)

`protocol/wwaa_core/crypto_pq/` contains liboqs-backed signature and KEM operations and the sealed-box primitive. `protocol/wwaa_verify2/` independently implements canonical JSON, tagged digests, Merkle verification, canonical reports, and SLH-DSA verification using only the standard library. `protocol/wwaa_core/demurrage_q64.py`, `protocol/wwaa_core/accrual_spec.py`, and `protocol/wwaa_core/vouch/` implement pure integer arithmetic.

`protocol/wwaa_core/types/`, `protocol/wwaa_core/canonical.py`, `protocol/wwaa_core/dst.py`, and the signer and ledger contract modules freeze typed records, closed registries, canonical bytes, digest tags, and operation shapes. `docs/design/CONTRACTS.md` indexes those contracts and their limits. `BOUNDARIES.md` describes the static plane, dependency, import, AST, vocabulary, and htmx checks that now exist and the runtime checks that remain planned.

Three applications under `apps/` and the demo control under `scenarios/control/` run on built-in sample data through in-memory ports. They have been tested on built-in sample data and, through SDK adapters, against a recorded stub node; they have not yet been verified against a running node. Immutable story fixtures live under `scenarios/fixtures/`. `deploy/base/Dockerfile` defines separate protocol and application image lineages, and `tools/wp_check.py` runs package tests with no network and read-only source mounts. The generated SDK (`sdk/wwaa_app_sdk/`), the protocol services under `protocol/wwaa_services/` and the compose files under `deploy/` are present as unreviewed work in progress; they pass their package tests but have not yet run together as a stack.

## Planes — exists (M0-M3, partial); node bridge planned (M1)

| Plane | Current state | Responsibility and boundary |
|---|---|---|
| `protocol/` | Contracts and primitives exist; services are planned | Keys, mandates, envelopes, SPINE memory, VOUCH clearing, and checkpoint blocks; no application-domain semantics |
| `sdk/wwaa_app_sdk` (planned) | Planned M0/M1 | Application-side Local Agent API models, client, and event polling; no keys, hashing, signatures, or money arithmetic |
| `apps/` | Three standalone applications exist on built-in sample data | Mobile-friendly server-rendered domain workflows; no protocol imports, node connection, or ledger internals |
| `scenarios/` | Story fixtures and a standalone demo control exist | Scripted fixtures and controls; no real node-driven story or attack execution |

The only application-to-protocol bridge will be each owner's Local Agent API. Rental data will cross inside an opaque application-terms object that the protocol hashes but does not interpret. The API has only `read`, `draft`, `ingest`, and `sealed.open` capabilities; there is no signing, key, promotion-commit, or ledger-write capability.

The existing static boundary rules and their executable checks are described in `BOUNDARIES.md`; its runtime checks remain milestone gates.

## Draft, gate, and signer control flow — planned (M1)

The three-state result borrows RGT-012 (pp.110-111). The following is the PoC flow, not a claim that a complete CLI profile exists.

```text
app or proposer       owner node                    signer
       | unsigned DraftIntent |                         |
       |-------------------->| deterministic gate      |
       |                     | ALLOW / DENY /           |
       |                     | INDETERMINATE            |
       |                     | only ALLOW: exact bytes  |
       |                     |------------------------>|
       |                     |     stateless recheck    |
       |                     |<------------------------|
       |                     |       signature          |
       |<--------------------| result / event feed      |
```

A denied or uncertain draft stops before the signer socket. Outbound signed envelopes go from the node to peer nodes and the ledger. Inbound envelopes are verified at the node border and captured as Episodes; applications poll their own node's event feed, and nodes do not call applications. Owner-only mandate, policy-epoch, promotion, and rebind approvals use a separate owner console and cold-root signature.

Today the underlying crypto functions and frozen contract types exist. There is no gate, node API, signer daemon, or owner console on this branch (POC-DEC-14, POC-DEC-17).

## Containers and networks — planned (M0 topology, M1-M4 services)

The full design has 24 long-running containers and two one-shots. Each of four runtimes has a node and signer. Shared protocol services are a keyless sequencer, three validators, a watchtower, an inspector, an owner console, and a simulated cold device; Nomad also has an independent import-verification container. Four applications, the scenario runner, red-team actor, and one edge proxy complete the design.

```text
browser on loopback
        |
    edge proxy                 harness network: scenario runner, controls
        |
 application UIs == private two-member network == owner nodes == mesh == sequencer
                                                         |                  |
                                                     signer socket       ledger network
                                                     (no network)       three validators
```

Every network except `edge` is internal. A node has separate listeners on its application network and the mesh. Signers, the cold device, and the import verifier have no network and communicate over socket volumes. Only the edge proxy publishes loopback ports: inspector 8080, guest 8081, host 8082, Nomad 8083, demo control 8084, publisher 8085, and owner console 8088. Inter-container HTTP is plaintext; the HTTPS pilot expectation is unmet (POC-DEC-04, POC-DEC-29).

Service hardening is planned: non-root users, read-only root filesystems, dropped capabilities, no-new-privileges, memory and process limits, named volumes rather than host bind mounts, and no Docker socket. None of these service containers is defined on this branch.

## Key custody — planned (M1); primitive operations exist (M0)

Each key holder will generate its own keys at first start. A signer-only key volume will hold hot delegate, adjudicator, and KEM secrets; a separate socket volume will be shared only with its node. Peer user IDs will be checked. Cold roots will live in one simulated `cold-device` container (planned), while the owner console holds no key. One simulated device therefore holds every demo owner's cold root, and all holders share one kernel and operator.

The current crypto package separates public operations from secret-key operations in `protocol/wwaa_core/crypto_pq/public.py` and `protocol/wwaa_core/crypto_pq/secret.py`. This source-level split exists; process and volume enforcement is planned. No key is intended to cross the Local Agent API (POC-DEC-25).

## Ledger and checkpoint blocks — planned (M1)

A SQLite double-entry journal will be the book of record, consistent with the draft's ordinary-SQL reference point (p.155). The keyless sequencer will batch journal rows into hash-linked checkpoint blocks. Three validators will re-execute on separate replicas and sign; two signatures give issuer finality, and later payout or release operations wait for it. One operator controls all three validators.

Blocks will reuse selected field names from the checkpoint sketch (p.464), bind the validator set and threshold, and carry a cumulative `history_root` plus an `omniroot` over PoC-selected ledger sub-state roots. That use of `omniroot` differs from visibility-compartment commitments on p.242 (POC-DEC-05). The independent verifier currently covers JCS, tagged digest, Merkle, report, and signature primitives only; block and bundle verification are planned (POC-DEC-04).

## Memory and bill of materials — planned (M1 and M2)

State, Procedures, Invariants, Notes, and Episodes will use immutable revisions, compare-and-set heads, hash-chained events, and event-derived status. All external observations enter Episodes. Only the adjudicator key commits promotion; promotion into Procedures additionally needs cold-root approval. There is no `believed` flag (POC-DEC-15).

A SPINE-BOM manifest will name the memories, terms, and mandate behind an answer, with limits and a completeness label. Act 1 plans to expose the booking decision's BOM on the receipt. Act 2 plans to bind a royalty policy to a use receipt, an immutable BOM revision, and a policy digest; an edge or citation alone creates no payment obligation (POC-DEC-10).

## Money rules — arithmetic exists (M0); ledger integration planned (M1 and M2)

The fixture asset is `knc:fixture:wwaa-poc`, exponent six, with no redemption or external value. Amounts and indices are base-10 integer strings on wire formats; the current pure functions use Python integers and never floats. Hourly epochs use `ALPHA_Q = 18446658111251684873`, `I(0) = 2**64`, and `I(e+1) = (I(e) * ALPHA_Q) >> 64`. Accounts store booked amount and reference epoch, and explicit balanced sweep legs credit an exempt commons account (POC-DEC-20, POC-DEC-32).

Spendable balances, holds, bonds, and liens decay under the brief's extension. A carry buffer prefunds a hold so its live value covers principal through its time limit. Reads and routine sweeps do not mutate a hold; only payout or terminal operations touch it. A frozen dispute slice is settled around rather than re-tranched. At the pinned limit, the terms' default executes. This deliberately departs from SYS-009's exclusions on p.158 (POC-DEC-07).

Royalty allocation uses largest remainder over caller-supplied policy weights. The illustrative 70/28/2 and nested 60/40 splits are data, and commons fee offset is `max(0, fee - demurrage)`. Current tests cover arithmetic and golden numbers, not signed tariff acceptance, journal conservation, or a completed settlement (POC-DEC-08, POC-DEC-09).

## Cryptographic framing — primitives exist (M0); envelopes planned (M1)

The module uses pure SLH-DSA with context wwaa-poc/v1, exact suite lengths, and pinned liboqs 0.17.0 mechanisms. Cold-root and validator signatures use 128s; hot delegate and adjudicator signatures use 128f. The planned signed-context object binds account, policy epoch, purpose, audience, operation identifier, nonce, validity, and typed payload digest over canonical JSON (p.443). No envelope or mandate signing flow exists yet.

The sealed box performs a fresh FrodoKEM-640-SHAKE encapsulation, derives a one-use ChaCha20-Poly1305 key with SHAKE256, and binds caller context as associated data. Sender authentication must come from an enclosing signature, which is planned. The composition has had no independent review (POC-DEC-01, POC-DEC-02).

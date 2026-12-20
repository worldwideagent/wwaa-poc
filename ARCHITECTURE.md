# Architecture

This document distinguishes code on the current branch from the approved design. Page references are to the public draft WWAA v5.3; the control flow and container arrangement are PoC design choices following the separation proposed on p.366.

## Module map — exists (M0 and Act 1 services on the stack; M1 gate open)

`protocol/wwaa_core/crypto_pq/` contains liboqs-backed signature and KEM operations and the sealed-box primitive. `protocol/wwaa_verify2/` independently implements canonical JSON, tagged digests, Merkle verification, canonical reports, and SLH-DSA verification using only the standard library. `protocol/wwaa_core/demurrage_q64.py`, `protocol/wwaa_core/accrual_spec.py`, and `protocol/wwaa_core/vouch/` implement pure integer arithmetic.

`protocol/wwaa_core/types/`, `protocol/wwaa_core/canonical.py`, `protocol/wwaa_core/dst.py`, and the signer and ledger contract modules freeze typed records, closed registries, canonical bytes, digest tags, and operation shapes. `docs/design/CONTRACTS.md` indexes those contracts and their limits. `BOUNDARIES.md` describes the static plane, dependency, import, AST, vocabulary, and htmx checks that exist and the runtime checks (`make boundaries-stack` and milestone gates).

Four applications under `apps/` (`wwaaa_client`, `openstay_host`, `nomad_client`, and `turnover_oracle`) and the demo control page under `scenarios/control/` connect to the running compose stack through `sdk/wwaa_app_sdk/` (`WWAA_NODE_URL`) and `HttpControlPort`, while retaining in-memory sample-data ports for local unit runs. Immutable story fixtures and the scripted narrative live under `scenarios/`. `deploy/base/Dockerfile` and `deploy/images/` define separate protocol, signer, application, and harness image lineages, `docker-compose.yml` and the compose files under `deploy/` define the local stack, and `tools/wp_check.py` runs package tests with no network and read-only source mounts. The Act 1 protocol services (`protocol/wwaa_services/agent_node/`, `isolated_signer/`, `cold_device/`, `ledger_node/`, `owner_console/`, `inspector/`, and `bootstrap/`) run together in the compose stack. Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open while the full hooks network check awaits later services. Later-milestone containers (`watchtower`, `nomad-verify2`, and `redteam-actor`) remain stubbed.

## Managed runs and verification

The host driver in `tools/demo_stack.py` selects a unique Compose project, a non-overlapping subnet and seven free loopback ports. It derives the bootstrap peers and browser origins from the same deployment manifest. The selector under `run/` contains the public routing information. No application receives access to Docker.

`make demo` drives the pages through the scenario runner. `make test-stack` adds checkpoints to the same story. The harness pauses at each checkpoint while `tools/live_acceptance.py` runs SDK checks inside the appropriate app container. Each app uses its own token and node. The recorded stub suite runs separately with no network.

`tools/act1_audit.py` reads evidence while the stack is stationary. An offline verifier under `tests/protocol/act1_audit/` reconstructs the journal from genesis and compares the transactions, postings and balances. It checks each recorded signature as well as the checkpoint quorum. The audit runs before probes that advance time or request a new mandate.

## Planes — exists (Act 1 runs on the stack; M1 gate open; M2–M4 planned)

| Plane | Current state | Responsibility and boundary |
|---|---|---|
| `protocol/` | Contracts, primitives, and Act 1 services exist (agent nodes, gate, isolated signers, cold device, sequencer, validators, owner console, inspector); `watchtower` and `nomad-verify2` remain stubbed | Keys, mandates, envelopes, SPINE memory, VOUCH clearing, and checkpoint blocks; no application-domain semantics |
| `sdk/wwaa_app_sdk` | Exists | Application-side Local Agent API models, client, and event polling; no keys, hashing, signatures, or money arithmetic |
| `apps/` | Four applications exist (`wwaaa_client`, `openstay_host`, `nomad_client`, `turnover_oracle`), wired to their owner nodes in compose and runnable standalone on sample data | Mobile-friendly server-rendered domain workflows; no protocol imports or ledger internals |
| `scenarios/` | Story fixtures, scripted Act 1 narrative, and demo control page exist (live `HttpControlPort` under `make web`, fail-closed off under `make up`, in-memory fixture port for unit tests); `redteam-actor` remains stubbed | Scripted fixtures, narrative execution, and governed demo controls |

The only application-to-protocol bridge is each owner's Local Agent API. Rental data crosses inside an opaque application-terms object that the protocol hashes but does not interpret. The API has only `read`, `draft`, `ingest`, and `sealed.open` capabilities; there is no signing, key, promotion-commit, or ledger-write capability.

The existing static boundary rules and their executable checks are described in `BOUNDARIES.md`; runtime boundary probes (`make boundaries-stack`) and milestone acceptance gates remain in progress.

## Draft, gate, and signer control flow — exists (Act 1 runs on the stack; M1 gate open)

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

A denied or uncertain draft stops before the signer socket. Outbound signed envelopes go from the node to peer nodes and the ledger. Inbound envelopes are verified at the node border and captured as Episodes; applications poll their own node's event feed, and nodes do not call applications. Owner-only mandate, policy-epoch, promotion, and rebind approvals use the separate owner console (`protocol/wwaa_services/owner_console/`), which polls each node's `GET /owner/v1/approval-requests` inbox (opening a hand-off URL is a shortcut, not the only entry point) and requests cold-root signatures from `cold-device`.

The deterministic gate (`protocol/wwaa_core/broker/`, `protocol/wwaa_services/agent_node/runtime/gate_runner.py`), Local Agent API, isolated signer daemon (`protocol/wwaa_services/isolated_signer/`), and owner console exist and run in the compose stack. Act 1 runs end to end on the stack, and the M1 gate remains open (POC-DEC-14, POC-DEC-17).

## Containers and networks — exists for Act 1 (M1 gate open; M3–M4 stubs)

The full design has 24 long-running containers and two one-shots (`deploy/services.manifest.json`, plus optional-profile `edge-lan` and `ollama-gateway`). Each of four runtimes has a node and signer. Shared protocol services are a keyless sequencer, three validators, a watchtower, an inspector, an owner console, and a simulated cold device; Nomad also has an independent import-verification container. Four applications, the scenario runner, red-team actor, and one edge proxy complete the design.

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

Service containers and hardening are defined in `deploy/compose.protocol.yml`, `deploy/compose.apps.yml`, `deploy/compose.harness.yml`, and `deploy/compose.edge.yml`: non-root users, `read_only` root filesystems, `cap_drop: ["ALL"]`, `no-new-privileges`, `mem_limit` and `pids_limit`, named volumes rather than host bind mounts, and no Docker socket. `watchtower`, `nomad-verify2`, and `redteam-actor` still run the placeholder stub image for later milestones. The runtime probes run under `make boundaries-stack`. The M1 gate remains open while the full hooks network check awaits the stubbed services.

## Key custody — exists (M1 gate open)

Each key holder generates its own keys at first start. A signer-only key volume holds hot delegate, adjudicator, and KEM secrets; a separate socket volume is shared only with its node, and peer user IDs are checked. Cold roots live in one simulated `cold-device` container (`deploy/compose.protocol.yml`, `protocol/wwaa_services/cold_device/`), while the owner console holds no key. One simulated device therefore holds every demo owner's cold root, and all holders share one kernel and operator.

The crypto package separates public operations from secret-key operations in `protocol/wwaa_core/crypto_pq/public.py` and `protocol/wwaa_core/crypto_pq/secret.py`, and per-plane images enforce this separation alongside the isolated signer and cold-device containers (`make images-check`). No key crosses the Local Agent API (POC-DEC-25).

## Ledger and checkpoint blocks — exists (Act 1 runs on the stack; M1 gate open)

A SQLite double-entry journal (`protocol/wwaa_ledger/`) is the book of record, consistent with the draft's ordinary-SQL reference point (p.155). The keyless sequencer (`protocol/wwaa_services/ledger_node/`) batches journal rows into hash-linked checkpoint blocks. Three local validators re-execute on separate replicas and sign with SLH-DSA-SHAKE-128s; two signatures give issuer finality, and later payout or release operations wait for it. One operator controls all three validators.

Blocks reuse selected field names from the checkpoint sketch (p.464), bind the validator set and threshold, and carry a cumulative `history_root` plus an `omniroot` over PoC-selected ledger sub-state roots. That use of `omniroot` differs from visibility-compartment commitments on p.242 (POC-DEC-05). The independent verifier (`protocol/wwaa_verify2/`) currently covers JCS, tagged digest, Merkle, report, and signature primitives only; block and bundle verification remain planned (POC-DEC-04).

## Memory and bill of materials — core store exists (Act 1 runs on the stack; M1 gate open; Act 2 planned)

State, Procedures, Invariants, Notes, and Episodes (`protocol/wwaa_core/spine/`) use immutable revisions, compare-and-set heads, hash-chained events, and event-derived status. All external observations enter Episodes. Only the adjudicator key commits promotion; promotion into Procedures additionally needs cold-root approval. There is no `believed` flag (POC-DEC-15).

A SPINE-BOM manifest (`protocol/wwaa_core/spine_bom/`) names the memories, terms, and mandate behind an answer, with limits and a completeness label. Act 1 shows the booking decision's bill of materials on the guest receipt. Act 2 plans to bind a royalty policy to a use receipt, an immutable BOM revision, and a policy digest; an edge or citation alone creates no payment obligation (POC-DEC-10).

## Money rules — arithmetic and Act 1 ledger handlers exist (Act 1 runs on the stack; M1 gate open; Act 2 planned)

The fixture asset is `knc:fixture:wwaa-poc`, exponent six, with no redemption or external value. Amounts and indices are base-10 integer strings on wire formats; the pure functions and ledger handlers use Python integers and never floats. Hourly epochs use `ALPHA_Q = 18446658111251684873`, `I(0) = 2**64`, and `I(e+1) = (I(e) * ALPHA_Q) >> 64`. Accounts store booked amount and reference epoch, and explicit balanced sweep legs credit an exempt commons account (POC-DEC-20, POC-DEC-32).

Spendable balances, holds, bonds, and liens decay under the brief's extension. A carry buffer prefunds a hold so its live value covers principal through its time limit. Reads and routine sweeps do not mutate a hold; only payout or terminal operations touch it. Before a refundable hold's time limit, only the payee may release it by a gated `HOLD_RELEASE`; at the pinned limit, the terms' default executes (ruling 23). A frozen dispute slice is settled around rather than re-tranched. This deliberately departs from SYS-009's exclusions on p.158 (POC-DEC-07).

Royalty allocation uses largest remainder over caller-supplied policy weights. The illustrative 70/28/2 and nested 60/40 splits are data, and commons fee offset is `max(0, fee - demurrage)`. Act 1 hold, payout, and release handlers run in the ledger and on the Act 1 stack, while Act 2 signed tariff acceptance and royalty settlement on the stack remain planned (POC-DEC-08, POC-DEC-09).

## Cryptographic framing — exists (M1 gate open)

The module uses pure SLH-DSA with context wwaa-poc/v1, exact suite lengths, and pinned liboqs 0.17.0 mechanisms. Cold-root and validator signatures use 128s; hot delegate and adjudicator signatures use 128f. The signed-context object binds account, policy epoch, purpose, audience, operation identifier, nonce, validity, and typed payload digest over canonical JSON (p.443), and envelope and mandate signing flows run in `protocol/wwaa_core/wwap/`, `protocol/wwaa_core/mandates/`, and `protocol/wwaa_services/`.

The sealed box performs a fresh FrodoKEM-640-SHAKE encapsulation, derives a one-use ChaCha20-Poly1305 key with SHAKE256, and binds caller context as associated data; sealed deliveries travel inside signed WWAP envelopes. The composition has had no independent review (POC-DEC-01, POC-DEC-02).

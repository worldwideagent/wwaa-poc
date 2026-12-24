# Architecture

Page references use the folios of the [current v5.6.2 edition](docs/design/MIGRATION-5.6.md). The Compose deployment applies the separation described by CLI-001 and CLI-003 on p.381. Its control flow and container arrangement are local choices.

## WWAA v5.6 checkout

[Booking recovery](docs/design/CHECKOUT-5.6.md) adds a separate, opt-in loopback adapter. The host UI calls `sdk/wwaa_app_sdk/closure.py`. The service in `protocol/wwaa_services/agent_node/close_service.py` checks its fixture grant and delegates to `protocol/wwaa_services/agent_node/commerce_close.py`. The latter serializes the choice, reservation, order, inventory and accounting in SQLite. This service uses its own test database and a separate writer witness. The Local Agent API v1 does not contain these routes.

The existing node treats status and execution as separate requests for every action. Reconciliation asks the ledger or the peer what happened and sends nothing. An operation without a clear answer stays `UNKNOWN` and keeps its reservation. A second delivery needs its own request, `POST /agent/v1/operations/{operation_id}/redeliver`, with the original intent digest and `confirm_execute: true`. The node then looks up the outcome again, checks that the authority still holds and sends the stored signed bytes once.

## What an application sees

The SDK separates three results of a write. A typed error means the node answered and refused. `NodeUnreachable` means nothing was sent. `OutcomeUnknown` means the request may have arrived and the answer is missing or unusable. The application then checks the original operation. It does not send a new proposal. A repeat of the same request uses the same idempotency key.

An event cursor moves only after the application has handled the event. `EventPoller.handle_page` offers a failing event again and sets it aside after ten attempts, with a log entry, so later events still arrive. While the node is busy or out of reach, the event also gets at least two minutes, so a restart of the node costs no event. `AgentClient.read_events` reads the whole feed in pages and reports whether it reached the end.

Requests are closed and responses are open. The node refuses a request member that it does not define. The SDK ignores a response member that it does not know, passes on an unknown event kind and refuses a response that names a critical extension. An unknown decision, stage or action stops the call. The generated `SPECIFICATION_EDITION` names the edition behind the citations in the API models.

The checkout trust boundary ends at one local writer. It signs order, inventory and payment records with the same disposable Ed25519 key. A second SQLite file detects a stale main journal while the writer witness remains current. The checkout has no path to the Compose validator set, balances, Nomad importer or public SDK broker.

## Compose module map

`protocol/wwaa_core/crypto_pq/` contains liboqs-backed signature and KEM operations and the sealed-box primitive. `protocol/wwaa_verify2/` independently implements canonical JSON, tagged digests, Merkle verification, canonical reports, and SLH-DSA verification using only the standard library. `protocol/wwaa_core/demurrage_q64.py`, `protocol/wwaa_core/accrual_spec.py`, and `protocol/wwaa_core/vouch/` implement pure integer arithmetic.

`protocol/wwaa_core/types/`, `protocol/wwaa_core/canonical.py`, `protocol/wwaa_core/dst.py`, and the signer and ledger contract modules freeze typed records, closed registries, canonical bytes, digest tags, and operation shapes. `docs/design/CONTRACTS.md` indexes those contracts and their limits. `BOUNDARIES.md` describes the static plane, dependency, import, AST, vocabulary, and htmx checks that exist and the runtime checks (`make boundaries-stack` and milestone gates).

Four applications under `apps/` (`wwaaa_client`, `openstay_host`, `nomad_client`, and `turnover_oracle`) and the demo control page under `scenarios/control/` connect to the running compose stack through `sdk/wwaa_app_sdk/` (`WWAA_NODE_URL`) and `HttpControlPort`, while retaining in-memory sample-data ports for local unit runs. Immutable story fixtures and the scripted narrative live under `scenarios/`. `deploy/base/Dockerfile` and `deploy/images/` define separate protocol, signer, application, and harness image lineages, `docker-compose.yml` and the compose files under `deploy/` define the local stack, and `tools/wp_check.py` runs package tests with no network and read-only source mounts. The Act 1 protocol services (`protocol/wwaa_services/agent_node/`, `isolated_signer/`, `cold_device/`, `ledger_node/`, `owner_console/`, `inspector/`, and `bootstrap/`) run together in the compose stack. Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open pending review of the complete boundary results.

## Managed runs and verification

The host driver in `tools/demo_stack.py` selects a unique Compose project, a non-overlapping subnet and seven free loopback ports. It derives the bootstrap peers and browser origins from the same deployment manifest. The selector under `run/` (not in repository) contains the public routing information. No application receives access to Docker.

`make demo` drives the pages through the scenario runner. `make test-stack` adds checkpoints to the same story. The harness pauses at each checkpoint while `tools/live_acceptance.py` runs SDK checks inside the appropriate app container. Each app uses its own token and node. The recorded stub suite runs separately with no network.

`tools/act1_audit.py` reads evidence while the stack is stationary. An offline verifier under `tests/protocol/act1_audit/` reconstructs the journal from genesis and compares the transactions, postings and balances. It checks each recorded signature as well as the checkpoint quorum. The audit runs before probes that advance time or request a new mandate.

The longer `make story RUN_ID=story` sequence calls this same audit before the second booking. After all four acts, `tools/story_audit.py` replays the entire booking ledger, verifies the signed inputs and votes, compares the original hold IDs, bond rows and budget anchors, and checks both import reports against the exported bundle. The old app, node and signer must remain stopped. A disposable networkless reader mounts only the outgoing node's data volume read-only and uses private temporary storage to read its SQLite export. The offline verifier in `tests/protocol/story_audit/` checks the imported operation against the original payment. The separate drill fixtures are outside this replay.

## Code planes

| Plane | Current state | Responsibility and boundary |
|---|---|---|
| `protocol/` | Agent nodes, gate, signers, cold device, sequencer, validators, owner console, inspector, watchtower proof checks, second verifier and isolated policy drills | Keys, mandates, envelopes, SPINE memory, VOUCH clearing, and checkpoint blocks; no application-domain semantics |
| `sdk/wwaa_app_sdk` | Exists | Application-side Local Agent API models, client, and event polling; no keys, hashing, signatures, or money arithmetic |
| `apps/` | Four applications exist (`wwaaa_client`, `openstay_host`, `nomad_client`, `turnover_oracle`), wired to their owner nodes in compose and runnable standalone on sample data | Mobile-friendly server-rendered domain workflows; no protocol imports or ledger internals |
| `scenarios/` | Story fixtures, scripted page interactions and demo controls. The live port uses demo hooks. Unit tests have a separate in-memory port. | Scripted fixtures, narrative execution, and governed demo controls |

In Compose the only application-to-protocol bridge is each owner's Local Agent API. Rental data crosses inside an opaque application-terms object that the protocol hashes but does not interpret. The API has only `read`, `draft`, `ingest`, and `sealed.open` capabilities; there is no signing, key, promotion-commit, or ledger-write capability.

The existing static boundary rules and their executable checks are described in `BOUNDARIES.md`; runtime boundary probes (`make boundaries-stack`) and milestone acceptance gates remain in progress.

## Draft, gate, and signer control flow — exists (Act 1 runs on the stack; M1 gate open)

The three-state result borrows RGT-012 (p.125). The following is the PoC flow, not a claim that a complete CLI profile exists.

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

## Containers and networks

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

In the default stack every network except `edge` is internal. A node has separate listeners on its application network and the mesh. Signers, the cold device, and the import verifier have no network and communicate over socket volumes. Only the edge proxy publishes loopback ports: inspector 8080, guest 8081, host 8082, Nomad 8083, demo control 8084, publisher 8085, and owner console 8088. Inter-container HTTP is plaintext; the HTTPS pilot expectation is unmet (POC-DEC-04, POC-DEC-29).

`deploy/edge/profiles.py` renders an explicit configuration for one optional relay from the four generated Compose files. The phone configuration publishes only the three mobile apps on the selected private IPv4 address. Their configured public origins match ports 9081–9083 so forms retain their Origin and CSRF checks. The relay reaches the apps through the existing edge proxy.

The model configuration connects the guest app to `ollama-gateway` over the internal `llm` network. Only that gateway joins the additional outbound `llm-out` network. Its fixed TCP route goes to `host.docker.internal:11434`. The guest supplies only a goal and selected context to the model. It checks the response shape and gives the unsigned proposal to the existing application adapter and node gate. A 400 response to a schema-constrained completion allows one retry requesting a JSON object. Other errors stop that attempt. The model gets no node client, application bearer token or signing key.

Service containers and hardening are defined in `deploy/compose.protocol.yml`, `deploy/compose.apps.yml`, `deploy/compose.harness.yml`, and `deploy/compose.edge.yml`: non-root users, `read_only` root filesystems, `cap_drop: ["ALL"]`, `no-new-privileges`, `mem_limit` and `pids_limit`, named volumes rather than host bind mounts, and no Docker socket. Run `make boundaries-stack` against the selected deployment to check reachability. The historical Act 1 network probe counts exclude services added later.

## Key custody — exists (M1 gate open)

Each key holder generates its own keys at first start. A signer-only key volume holds hot delegate, adjudicator, and KEM secrets; a separate socket volume is shared only with its node, and peer user IDs are checked. Cold roots live in one simulated `cold-device` container (`deploy/compose.protocol.yml`, `protocol/wwaa_services/cold_device/`), while the owner console holds no key. One simulated device therefore holds every demo owner's cold root, and all holders share one kernel and operator.

The crypto package separates public operations from secret-key operations in `protocol/wwaa_core/crypto_pq/public.py` and `protocol/wwaa_core/crypto_pq/secret.py`, and per-plane images enforce this separation alongside the isolated signer and cold-device containers (`make images-check`). No key crosses the Local Agent API (POC-DEC-25).

## Ledger and checkpoint blocks — exists (Act 1 runs on the stack; M1 gate open)

A SQLite double-entry journal (`protocol/wwaa_ledger/`) is the book of record, consistent with the draft's ordinary-SQL reference point (p.170). The keyless sequencer (`protocol/wwaa_services/ledger_node/`) batches journal rows into hash-linked checkpoint blocks. Three local validators re-execute on separate replicas and sign with SLH-DSA-SHAKE-128s; two signatures give issuer finality, and later payout or release operations wait for it. One operator controls all three validators.

Blocks reuse selected field names from the checkpoint sketch (p.517), bind the validator set and threshold, and carry a cumulative `history_root` plus an `omniroot` over PoC-selected ledger sub-state roots. That use of `omniroot` differs from visibility-compartment commitments on p.257 (POC-DEC-05). The second verifier in `protocol/wwaa_verify2/` checks the exported checkpoint chain and reconstructs history commitments from the included transactions. The detailed journal replay in `make audit` is a separate Act 1 check (POC-DEC-04).

## Memory and bill of materials

State, Procedures, Invariants, Notes, and Episodes (`protocol/wwaa_core/spine/`) use immutable revisions, compare-and-set heads, hash-chained events, and event-derived status. All external observations enter Episodes. Only the adjudicator key commits promotion; promotion into Procedures additionally needs cold-root approval. There is no `believed` flag (POC-DEC-15).

A SPINE-BOM manifest (`protocol/wwaa_core/spine_bom/`) names the memories, terms, and mandate behind an answer, with limits and a completeness label. Act 1 shows the booking decision's bill of materials on the guest receipt. For the second booking, `protocol/wwaa_services/agent_node/runtime/procedures.py` checks the captured module against its seeded publication, content digest and complete declared dependency set. It records a validation receipt before the owner and adjudicator can promote the revision. The demonstration uses one preconfigured procedure. It does not execute arbitrary publisher code.

The ledger records Maya's signed grant, licence and royalty policy. Alex's offer pins the licence, policy, bill of materials and fee. At checkout both parties sign an observation whose measurements digest identifies a specific use receipt. Validators check the signed attestation, utilisation event and receipt for that booking before settling. A citation alone creates no payment obligation (POC-DEC-10).

## Money rules

The fixture asset is `knc:fixture:wwaa-poc`, exponent six, with no redemption or external value. Amounts and indices are base-10 integer strings on wire formats; the pure functions and ledger handlers use Python integers and never floats. Hourly epochs use `ALPHA_Q = 18446658111251684873`, `I(0) = 2**64`, and `I(e+1) = (I(e) * ALPHA_Q) >> 64`. Accounts store booked amount and reference epoch, and explicit balanced sweep legs credit an exempt commons account (POC-DEC-20, POC-DEC-32).

Spendable balances, holds, bonds, and liens decay under the brief's extension. A carry buffer prefunds a hold so its live value covers principal through its time limit and the claim window of its terms (ruling 20). Reads and routine sweeps do not mutate a hold; only payout or terminal operations touch it. Before a refundable hold's time limit, only the payee may release it by a gated `HOLD_RELEASE`; at the pinned limit, the terms' default executes (ruling 23). A frozen dispute slice is settled around rather than re-tranched. The original departure is recorded in POC-DEC-07. The revised SYS-009 (p.173) protects face amounts while subjecting private backing to the adopted index. The fixture uses hourly booked balances and lacks the full share, restitution and recovery rules of Chapter 39.

The accepted tariff sets a 70/28/2 split for the 10 KNC fee. Largest-remainder allocation divides the upstream 28% pool again in a 60/40 ratio. The commons reserve gets `max(0, commons share - hold decay)`. A single settlement transaction pays Alex, Maya, the upstream accounts and the commons. The publisher reads the committed allocation using the use receipt digest. Registrations and the consultation occupy earlier blocks (POC-DEC-08, POC-DEC-09).

## Transfer of a disputed stay

A signed case intent binds the hold, terms, parties, amount and evidence digest. Freezing 50 KNC changes the disputed slice without moving funds or re-anchoring the hold. At export the node records one active disputed stay and its checkpoint watermark. The owner's cold key signs a writer change naming the standby delegate, destination KEM key, next policy epoch, writer fence and digest of unresolved hold IDs. The sequencer and validators check the prior epoch and unresolved effects. They derive the new runtime keys from the same standby entry in genesis and retain the cold root. The updated keyset retires the old delegate. A reissued mandate that continues the same budget authority keeps the original account's spending history.

The bundle includes the checkpoint chain, active summary, terms, signed mandate, signed rebind, journal history and signed opening envelope. The primary checker in `protocol/wwaa_services/agent_node/runtime/bundle_checks.py` and the standard-library checker in `protocol/wwaa_verify2/bundle.py` produce canonical import reports. The receiver requires byte equality and checks the current writer, checkpoint, hold and original operation against the ledger before restoring state. It can look up that operation under its original ID without sending a second payment. The transfer covers a single first rebind. It does not reproduce an entire node database (POC-DEC-18).

A co-signed completion can settle the 350 KNC undisputed part. Both parties must sign the same disposition for the frozen slice. Each signature retains its own operation ID and the final signer supplies the request ID. The release returns the live remainder, including unused carry.

## Isolated policy drills

The control page requests named drills from `redteam-actor`. The handlers in `protocol/wwaa_services/drills/` create disposable identities and exercise the gate, mandate, stale-key and rights checks. For the conflicting-observation drill, the public checks in `protocol/wwaa_services/watchtower/` verify both signed bodies. An in-memory journal records the decision and freezes free cover. After the response window, a second checkpoint records the capped forfeiture. The reduced-cover case measures the shortfall. The sham transaction compares actual refund postings with sweeps of two equally funded idle accounts.

The running controls use fresh 128s validator keys in a single process. Unit tests explicitly select the 128f test profile for these journals. Their block heights start locally and their checkpoint digests identify fixture results. No drill adds a transfer or checkpoint to the booking history in the inspector. The ledger for the three bookings uses the separate 128s validator services described above.

## Cryptographic framing — exists (M1 gate open)

The module uses pure SLH-DSA with context wwaa-poc/v1, exact suite lengths, and pinned liboqs 0.17.0 mechanisms. The booking ledger uses 128s for cold-root and validator signatures and 128f for hot delegate and adjudicator signatures. The signed-context object binds account, policy epoch, purpose, audience, operation identifier, nonce, validity, and typed payload digest over canonical JSON (compare the draft action in Appendix AI.1, p.610), and envelope and mandate signing flows run in `protocol/wwaa_core/wwap/`, `protocol/wwaa_core/mandates/`, and `protocol/wwaa_services/`.

The sealed box performs a fresh FrodoKEM-640-SHAKE encapsulation, derives a one-use ChaCha20-Poly1305 key with SHAKE256, and binds caller context as associated data; sealed deliveries travel inside signed WWAP envelopes. The composition has had no independent review (POC-DEC-01, POC-DEC-02).

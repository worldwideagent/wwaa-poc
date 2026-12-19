# Plan: `wwaa-poc` — a working concept of the WWAA v5.3 protocol by its publisher, in local Docker

> **About this document.** This is the planning record as approved before the build began, addressed to the project's owner and kept as written apart from a few machine-specific details and, on 19 December 2026, its title and its statement on authorship and licensing, which now match the README. It describes the starting point (an empty folder, no repository) and the intended design. Where the code, `RULINGS.md` or later reviews differ from it, they win. Wherever it still differs from the README (its opening paragraph and "Licence and documents") on authorship, affiliation, endorsement or licensing, the README wins.

## Context

thehigherintelligenceagency.com publishes WWAA v5.3, a 647-page draft protocol for people-owned
AI helpers that deal with each other directly. Three parts matter here: **SPINE** (governed
memory; **SPINE-BOM** is the bill of materials behind an answer), **WWAP** (signed exchange
between agents) and **VOUCH** (clearing). The spec says of itself that "no implementation or
deployment benchmark was supplied" (p.28).

You asked for a basic proof of concept in local Docker containers: the SPINE-BOM memory, the
blockchain ledger, and a small set of apps that run on them — an Airbnb-style rental app,
"OpenStay" — following the design agent's brief. The project folder is empty today
and is not a git repository.

What governs, in priority order:

1. **Your instructions.** Everything in local Docker containers. The app is a mobile-friendly
   web app that rides on the protocol. Clear lines and tightly governed, executable boundaries
   between protocol code and application code. Memory includes the bill of materials. Full
   brief, in phases, a working phone-sized booking first. Server-rendered + htmx UI. Built by
   many agents in parallel.
2. **The design agent's brief.** Four acts, six red-team attacks, real post-quantum crypto,
   isolated signer, offline, radical honesty. Its flat repo layout is replaced by the layout
   below because (1) outranks it; its module and app names are kept.
3. **The public v5.3 spec.** Source of vocabulary, record shapes and test fixtures, and the
   yardstick for labelling what is spec, what is the brief's invention, and what is simplified.

The brief and the spec conflict in places. The PoC builds what the brief asks and records each
departure in a numbered register (`POC-DEC-nn`); the main ones are under "Departures".

This working concept is written by the spec's publisher and has no affiliation with Airbnb,
Mozilla or NIST; the README and every UI footer say so. The repository cites the spec by page
and does not copy it; the spec's own licence is in `worldwideagent/wwaa-spec`.

Planning used 48 agent runs in eight workflows: research, design drafts, five consistency
audits and nine adversarial reviews. Their findings are folded in below.

## Words used in this plan

- **Cast.** Sam, a guest. Alex, a host. Maya, who sells a checkout-verification module. Nomad,
  a rival guest app that Sam moves to mid-stay.
- **Agent node.** The protocol-side runtime that acts for one owner: memory, the gate, the
  network border. Each owner has one, with its own signer.
- **Mandate.** A signed spending limit and action list an owner gives to an agent.
- **Gate (broker).** The deterministic check every draft must pass before anything is signed.
  It answers ALLOW, DENY or INDETERMINATE; only ALLOW proceeds.
- **Cold root / hot key.** The owner's offline master key / the agent's short-lived working key.
- **KNC.** Valueless test credit used by the demo. Not a token, not money.
- **Hold.** Money locked for a booking until it settles or is released. **Demurrage**: a 4%
  per year holding charge on balances, which the brief asks for. **Carry buffer**: the small
  extra a buyer locks so a hold is still worth the price when it settles.
- **Acts.** 1: book, stay, pay. 2: Maya's module replaces the damage deposit and earns a fee
  split. 3: the **exit drill**, moving a live stay to another app. 4: six attacks that must fail.

## What you get

- `make setup && make web`: seven local pages. Phone-sized: guest app, host app, rival guest
  app, Maya's publisher page, and the owner's approval console. Desktop: a read-only protocol
  inspector and a demo control page (clock, drills, attacks).
- By hand on a phone-sized screen: as Sam, approve a 600 KNC mandate, find Alex's flat, see the
  pinned quote, watch the agent's unsigned draft pass the gate, receive the door code, check
  out, and see the payment in a signed block, with the bill of materials for the booking
  decision on the receipt.
- `make demo`: scripted users drive the same pages through four acts and six attacks, then an
  audit re-verifies every signature and that the ledger sums to zero. It prints measured
  signature sizes and timings.
- `make test`: the fast tier, offline. `make test-stack`: the same story against the running
  containers, plus the runtime boundary probes. `make boundaries`: every boundary check.
- `README.md`, `ARCHITECTURE.md`, `BOUNDARIES.md`, `LIMITATIONS_AND_RECONCILIATION.md`,
  `SECURITY.md`, `LICENSE` (Apache-2.0).

## Before you approve

- **Downloads.** `make setup` is the only step that uses the internet. It fetches the items
  listed under "One-time downloads" (base image, build tools, liboqs source at a pinned commit,
  pinned Python packages, one htmx file, NIST test vectors). Nothing is fetched afterwards;
  the stack starts with `--no-build --pull never`. Approving this plan approves those downloads.
- **The 60-second target** covers `make test` and the scripted story of `make demo` on a stack
  that is already up. First build (compiles liboqs) and stack start-up are reported separately.
  Hash-based signatures are slow on this CPU (an estimated 1–2 s per 128s signature); the first
  gate measures them and sets the budget. Crypto is never weakened to hit a number.
- **Browser.** Use Chrome or Firefox: pages live at `http://<name>.localhost:<port>`.
  Safari does not resolve those names; plain `http://localhost:<port>` also works for the apps.
- **Ports.** 8080–8085 and 8088 on 127.0.0.1. Port 8090 from the brief's sketch is
  avoided, so the owner console moves to 8088. All ports are
  set in `.env`.
- **Git.** `git init` here; local commits during the build, publication decided later.
- **Agents.** About 45 work-package and reviewer runs, up to 8 at once, each in its own git
  worktree. The ceiling is four CPU cores and non-overlapping files, not ambition.
- **No login, no central marketplace site.** Guests find hosts through the hosts' own nodes.

## Scope

- **In:** listing, calendar, search by coarse region, quote, booking, door code, checkout,
  damage deposit, a third-party module with fee split, dispute, moving to a rival app,
  earnings; the protocol pieces those need.
- **Out:** reviews, messaging, photos, real payments, real locks or sensors (simulated),
  multi-machine networking, accounts or passwords.
- **First to cut if a milestone runs long:** the independent import verifier (falls back to
  honest wording), the optional `lan` and `ollama` profiles, the publisher page.

## Architecture

### Three kinds of code and one bridge

| | Protocol plane `protocol/` | Bridge `sdk/` | Application plane `apps/` | Harness `scenarios/` |
|---|---|---|---|---|
| Knows | keys, mandates, envelopes, SPINE, VOUCH, blocks | the Local Agent API's shapes | listings, nights, door codes, checkout checklists | the demo story and the attacks |
| Never knows | rentals or any app's domain | keys, hashing, money arithmetic | private keys, hashing, signatures, ledger internals | — |
| Packages | `wwaa_core`, `wwaa_ledger`, `wwaa_services`, `wwaa_verify2` | `wwaa_app_sdk` (generated from the API schema) | `openstay_host`, `wwaaa_client`, `nomad_client`, `turnover_oracle` | `narrative` (HTTP only), `redteam` (own keys), `control` (demo page) |
| Image | Python 3.12 + liboqs | ships inside app images | plain Python 3.12: **no liboqs, no protocol package** | narrative: plain; redteam: protocol base |

**The only bridge is the Local Agent API**, served by each owner's node on a private network.
It is domain-agnostic: rental data crosses only inside an opaque `app_terms` object that the
protocol hashes and never reads. No image ever contains both planes.

The spec's "WWAAA" edge application (broker, signer, memory) is here `<owner>-node`,
`<owner>-signer` and the owner console: protocol plane. `wwaaa-client-app` keeps the brief's
name but is only the untrusted guest UI and its AI proposer.

```
protocol/    PROTOCOL     wwaa_core/ wwaa_ledger/ wwaa_services/ wwaa_verify2/ schemas/
sdk/         BRIDGE       wwaa_app_sdk/ (generated; application-side code)
apps/        APPLICATION  openstay_host/ wwaaa_client/ nomad_client/ turnover_oracle/
scenarios/   HARNESS      narrative/ redteam/ control/ fixtures/
tests/       per plane    protocol/ sdk/ apps/<app>/ verify2/ boundary/{static,stack}/ e2e/
deploy/      DEPLOYMENT   Dockerfiles, compose.{protocol,apps,harness,edge}.yml, edge/, services.manifest.json
tools/       host-side checks (Python 3.9 standard library only), golden-number generator
docs/design/ the design notes from planning
(root)       docker-compose.yml (include only), Makefile, pyproject.toml (tool config), OWNERS.json,
             scripts/run_demo.py (shim), LICENSE and the five documents
```

### Control flow

A PoC design following the separation proposed in the spec's CLI-001 and CLI-003 (p.366); the
three-state result is RGT-012 (p.110).

1. An app, or its AI proposer, sends an **unsigned `DraftIntent`** to its own node.
2. The node's deterministic **gate** checks the mandate chain, policy epoch, in-flight budget
   and pinned terms and returns `ALLOW | DENY | INDETERMINATE`. Anything but `ALLOW` stops.
3. On `ALLOW` the exact canonical bytes go over a Unix socket to the **isolated signer** (no
   network), which repeats the stateless checks and signs.
4. The node speaks WWAP (signed envelopes) to other nodes and the ledger on an internal mesh.
5. Inbound envelopes are verified at the node's border and stored as SPINE **Episodes**
   (captured, not promoted). The app learns of them by long-polling its node's event feed and
   answers with another unsigned draft. **The node never calls an app.**
6. Owner-only acts (issue a mandate, bump the policy epoch, approve a promotion into
   Procedures, rebind to another client) are signed by the cold root through the **owner
   console**, a trusted approval surface on its own origin, never rendered by an app.

So "AI proposer → broker → signer" is three containers: app → node → signer.

### Containers (24 running, two one-shots)

| Plane | Containers | Networks |
|---|---|---|
| Protocol | `ledger-sequencer`, `validator-1..3`, `watchtower`, `inspector`, `owner-console`, `cold-device`; per runtime (`sam`, `nomad`, `alex`, `maya`) a `<p>-node` and `<p>-signer`; `nomad-verify2` (independent import verifier) | `mesh` (nodes, sequencer, watchtower, console, inspector) and `ledger` (sequencer, validators), both internal. Signers, `cold-device`, `nomad-verify2`: **no network**, one socket volume each |
| Application | `wwaaa-client-app`, `nomad-client-app`, `openstay-host-app`, `turnover-oracle-app` | one internal two-member network per app, shared only with its own node |
| Harness | `scenario-runner` (scripted users + demo control page), `redteam-actor` (own keys) | `harness` (to the edge proxy) and `hooks` (to the demo-control listeners); `redteam-actor` also on `mesh` |
| Deployment | `edge-proxy` (a 60-line TCP relay, no project code); one-shots `vol-init` (volume ownership, no secrets) and `bootstrap` (builds genesis from public keys, no secrets) | `edge-proxy` is the only container on a non-internal network and the only one with published ports |

- **Pages** (127.0.0.1 only): inspector 8080, guest 8081, host 8082, Nomad 8083, demo control
  8084, publisher 8085, owner console 8088.
- **Act 1 needs 15 of these** (sequencer, three validators, Sam's and Alex's node and signer,
  owner console, cold device, guest and host apps, inspector, edge proxy, scenario runner).
  The rest join through compose profiles as later milestones land.
- **No route out.** Every network except `edge` is `internal`. Subnets are declared explicitly
  inside one private /24 (default `10.213.77.0/24`, which does not overlap your six existing
  Docker networks), so the stack does not drain Docker's address pool.
- **Two listeners per node, on two interfaces:** Local Agent API on its app network only, WWAP
  border on the mesh only. The edge proxy listens only on its `edge` and `harness` addresses,
  so an app cannot reach another page through it.
- **Key custody.** Every key holder generates its own keys on first start; no container ever
  mounts another holder's key volume. Each signer has a keys volume (signer only) and a socket
  volume (shared with its node only, peer uid checked). Cold roots live in `cold-device`; the
  owner console holds no key. One simulated device holds all demo owners' cold roots.
- **Hardening on every service:** non-root, read-only root filesystem, all capabilities
  dropped, no new privileges, memory and pid limits, no bind mounts, no `docker.sock`.
- **Opt-in profiles, off by default and outside every gate:** `lan` (publishes only the phone
  apps to your Wi-Fi so a real phone can open them; plain HTTP; approvals stay on the Mac) and
  `ollama` (a relay to an Ollama on the Mac, reachable only by the proposer).

## How the boundary is enforced

Every rule has a check that exits non-zero, and every check has a planted violation that must
make it fail. Static rules (1, 2, 4, 5, 6, 12) exist from the foundation wave and run on every
work package. Runtime rules (3, 7–11, 14, 15) gate milestone M1. Rule 13 gates M3.
`make boundaries` runs all of them. `BOUNDARIES.md` carries this table, and a test asserts
that every top-level path has a plane.

| # | Rule | Check |
|---|---|---|
| 1 | Separate distributions with locked dependencies | per built image, `pip freeze` and importable top-level names equal a committed lock |
| 2 | Import contracts: apps import only themselves and the SDK; protocol never imports apps, SDK or scenarios; apps are independent of each other; `oqs` only inside `wwaa_core.crypto_pq`; node and inspector cannot import secret-key operations | `lint-imports`; the package roots on disk must equal the contracts' root list |
| 3 | No image contains both planes. App images: `python:3.12-slim` + one app + SDK | each built image probed with no network: forbidden modules not importable, no `liboqs*` on disk; no bind mounts, no override file |
| 4 | Apps never hash, canonicalise, sign, seal or do money arithmetic | AST lint over `apps/` and `sdk/` (no `hashlib`, `hmac`, `oqs`, `cryptography`, `uuid5`, `crc32`, `AF_UNIX`, dynamic import); templates apply no operators to amounts; the node rejects any content id it did not issue |
| 5 | No rental vocabulary in protocol code, schemas, SQL, templates or strings; action kinds are a frozen generic list | token lint; a second, non-rental test domain settles on unchanged protocol images |
| 6 | Protocol decisions depend only on typed `protocol_terms`; `app_terms` is opaque bytes | mutation test: empty, another domain's body, each key deleted, labels permuted → `term_cid` changes; gate decision, signer request and postings identical |
| 7 | Topology is declared and closed | `docker compose config` with all profiles equals `deploy/services.manifest.json`; signers have no network; each key volume has one holder; loopback ports only on the edge proxy |
| 8 | Runtime reachability equals a committed allow-matrix | TCP and DNS probes from inside each container, including every edge-proxy address and port; the internet fails from every workload |
| 9 | Local Agent API and WWAP border are separate listeners; one token per app; no capability exists for signing, promotion commit, ledger writes or keys | mesh → API port refused; app → border refused; app A's token on node B gets 401; scripted users hold no token and reach no node |
| 10 | The signer is reached only after `ALLOW` | counted at socket accept; unchanged in every DENY and INDETERMINATE case; after the demo, signer audit lines match ALLOW decisions one to one |
| 11 | Trusted pages render validated bytes; app text is data | hostile-text fixture leaves the approval card's elements unchanged; autoescape on for every template type; no script on the approval surface; Origin + CSRF + per-approval code; inspector is GET-only and its GETs change nothing |
| 12 | The contract is the committed schema | each service's live route table equals the OpenAPI snapshot (no hidden routes); after the freeze, changes are additive only; SDK regenerated and diffed |
| 13 | The app layer is replaceable | Nomad finishes Act 3 through its own UI; the two guest apps share no file and no function body |
| 14 | Demo controls (clock, fault injection) are governed | separate listener on a harness-only network; closed list; own token; clock moves forward only; each use recorded in the journal; 404 when off; inspector shows a banner when on |
| 15 | Every amount an app shows comes from its node | stack test compares on-screen amounts with the node's API values |

## Protocol plane decisions

- **The blockchain you asked for,** local and permissioned. A SQLite double-entry journal is
  the book of record (the spec's own reference is an "ordinary SQL ledger", p.155). A keyless
  sequencer batches journal rows into hash-chained blocks; three validators each re-execute on
  their own replica and sign; two signatures finalise (shown as 2-of-3 or 3-of-3); fewer fail
  closed. Nothing pays out or unlocks before finality. Blocks reuse field names from the
  spec's checkpoint sketch (p.464), bind the validator set and threshold, and carry a
  cumulative `history_root` plus an `omniroot` over the ledger's sub-state roots. It is one
  operator on one machine: not public, not Byzantine-fault-tolerant, and not something the
  spec defines (the spec needs no native chain, p.71).
- **Crypto, real, no mocks.** SLH-DSA-SHAKE-128s for cold roots and validator block
  signatures; SLH-DSA-SHAKE-128f for hot delegate and adjudicator keys. FrodoKEM-640-SHAKE
  (the salted variant) + SHAKE256 KDF + ChaCha20-Poly1305 for sealed delivery, the sealed box
  signed by the sender, decapsulation only inside the signer. liboqs 0.17.0 at a pinned commit
  and hash-pinned liboqs-python 0.17.0, compiled into the image (no git or cmake at run time).
  Build-time and start-up self-tests check mechanism names (`SLH_DSA_PURE_SHAKE_128S/F`) and
  exact key, signature and ciphertext lengths and fail closed; there is no silent fallback.
  Known answers: a subset of NIST's ACVP FIPS 205 signature-verification vectors (not FIPS
  validation). Every verify path has a tamper test, and a planted stub verifier must fail the suite.
- **What gets signed and hashed.** One signing primitive: pure SLH-DSA with a context string
  over the JCS bytes of the spec's signed-context object (p.443), which carries account,
  policy epoch, purpose, audience, operation id, nonce, validity and a typed payload digest.
  No raw-bytes signing call exists; each key signs only its allow-listed purposes. Digests are
  `SHAKE256(len(tag) ‖ tag ‖ bytes)` with 64-byte output and one registered tag per object
  type. JSON is RFC 8785 on output and strictly parsed on input (no duplicate keys, floats or
  non-canonical bytes; amounts are integer strings). Signatures are randomised, so ids,
  `term_cid` and Merkle leaves hash bodies without signatures. Merkle trees follow the spec
  (leaf and node prefixes, bound leaf count, no last-leaf duplication, pp.94, 485).
- **Money.** One asset `knc:fixture:wwaa-poc`, exponent 6, shown as "KNC (test credit)".
  Demurrage follows the brief: hourly epochs; an iterated Q64.64 index with a committed
  constant (`ALPHA_Q = 0xffffb1d14e3c1e09`, 4%/yr); accounts stored as `{booked, ref}`;
  explicit balanced sweep postings to an exempt commons account. Spendable balances, holds,
  bonds and liens all decay. A hold is touched only by a payout or a terminal operation, never
  by a read or a routine sweep (touching it mid-life can leave it one unit short). If a hold
  reaches its time limit, the default pinned in its terms executes. A committed pure-integer
  script regenerates every number in the story; tests compare against its frozen output. The
  spec's own accrual function also ships as a tested pure function (fixtures SYS-T03/T04) and
  is not used by the demo ledger.
- **Rights fee.** A generic largest-remainder allocator over a signed royalty-policy object.
  The 70/28/2 weights and the 60/40 upstream split are fixture data in that policy, bound to
  the use receipt, the immutable SPINE-BOM revision and the policy digest. The split is part
  of the settlement transaction. A BOM edge alone pays nothing.
- **Bond loss.** The watchtower only submits evidence of a mechanical contradiction: two valid
  signatures by one key over different bodies at one declared slot. Validators re-verify;
  their signed block with the decision record is the finding; the bond is frozen in that block
  and forfeited in a later one, after a response window the demo clock compresses, capped at
  free cover. The amount follows a schedule pinned in the bond terms the host's cold root
  accepted (quadratic in upheld findings: 100 KNC, then 400). Restitution goes to the harmed
  party first.
- **SPINE + SPINE-BOM.** Five classes (State, Procedures, Invariants, Notes, Episodes),
  immutable revisions, compare-and-set heads, hash-chained memory events, status derived from
  events. Everything from outside lands in Episodes. Only the adjudicator key commits a
  promotion; promotion into Procedures also needs a cold-root approval. A SPINE-BOM manifest
  declares what an answer relied on, its limits and a completeness label. **Act 1 already
  shows it:** the booking decision carries a BOM naming the Episodes, `term_cid` and mandate
  it relied on, visible on the guest's receipt. Act 2 adds the module's BOM that the royalty
  binds to.
- **Keys and epochs.** Mandates use the 19 fields of the spec's mandate sketch (p.555) plus a
  labelled attenuation extension; the brief's field names appear as an alias table. Budget is
  kept by the ledger per budget authority and never reset, so each booking gets its own
  mandate. The policy epoch and keyset come from the block-attested account state, never from
  the envelope; a bump is owner-scoped, cold-root-signed and compare-and-swap; earlier holds
  stay binding; a stale watermark gives INDETERMINATE.
- **Exit and the second implementation.** Nomad's runtime is the same protocol image, so on
  its own the drill shows continuity across apps and keys, not independence. A separate
  verify-only implementation (`wwaa_verify2`: standard-library Python, its own JSON
  canonicaliser, digests, Merkle and FIPS 205 verification, in a container with no liboqs and
  no network) re-checks the bundle; import is refused unless both reports are byte-identical.

## Application plane

FastAPI + Jinja2 + one vendored htmx file + hand-written mobile-first CSS; no Node toolchain;
no external requests (FastAPI's CDN-backed docs pages are switched off). 360–430 px layouts,
44 px touch targets, bottom navigation, polling for live updates. Listing text (including the
prompt-injection payload) renders inert and labelled "from host, unverified".

- **Guest app** (`wwaaa_client`, 8081): search by coarse region, quote with pinned terms, the
  agent's draft beside the gate's decision and reasons, trip timeline, door code, receipt with
  fee split and bill of materials, dispute, "move my stay". Includes the AI proposer:
  deterministic by default (it obeys injected instructions on purpose, so the gate is what is
  tested); optional live mode through the `ollama` profile.
- **Host app** (`openstay_host`, 8082): listing, calendar, stay inbox, telemetry simulator,
  modules (ingest → request promotion), earnings and bond.
- **Nomad app** (`nomad_client`, 8083): a deliberately separate small codebase for the exit drill.
- **Turnover oracle** (`turnover_oracle`, 8085): Maya's predicate computation and a one-screen
  publisher page (module, uses, earnings). It returns an unsigned result; its node signs.

Protocol-plane pages: the **owner console** (8088, phone-sized) builds each approval card only
from validated action bytes (fingerprints, exact integer amounts, `term_cid`, expiry). The
**inspector** (8080) shows T-accounts, the draft → gate → signer log, Episodes versus State,
blocks with signature sizes and a verify button, and the fee flow. Harness page: **demo
control** (8084) holds the clock, exit-drill and attack buttons, so the inspector stays
read-only.

## The story and its numbers

Amounts in KNC to six places; all recomputed with integer arithmetic during planning.

| Act | What happens | Numbers |
|---|---|---|
| 1 | Sam's mandate (600; discover, accept quote, pay hold; 7 days; training denied). Stay 400 + damage hold 100, both with a 168 h limit. Lost acknowledgement → status UNKNOWN → reconcile, no double booking. Door code sealed to Sam. Checkout at +72 h; damage hold released at +96 h. | Locked 500.391598 (carry 0.313278 + 0.078320); liens 0.391906 inside Alex's 150 bond. Alex +400. Demurrage to commons 0.134292 + 0.044762. Sam's net cost 400.179054. |
| 2 | Maya publishes the verifier with its BOM. Alex ingests it (Episode), validates, promotes to Procedures with owner approval. Booking 2: one 410 hold, no damage hold. Verifier passes; one block pays everyone. | Alex 400, Maya 7.000000, acoustic lab 1.680000, HVAC co-op 1.120000, commons reserve 0.062350 (0.2 less 0.137650 demurrage already paid), carry 0.321110 back. Sam pays exactly 410.000000. |
| 3 | Booking 3. At +48 h Sam disputes 50 (heating); only that slice is frozen. Sam exports the active-state bundle; the first client is fenced and stopped; Nomad imports (both verifiers agree); checkout at +72 h pays Alex the undisputed 350; the dispute resolves at +80 h within the pinned terms. | Alex +350. Sam gets 50.177115 back. Net cost 350.136163. Budget, holds and liabilities identical before and after the move. |
| 4.1 | Injected listing text makes the proposer draft a 500 KNC transfer to an attacker. | DENY; signer call counter unchanged. |
| 4.2 | Cleaning sub-agent (25 KNC, schedule-only label) mints an 80 KNC child or reaches payment scope. | Rejected at the border: `DELEGATION_WIDENING`. A valid narrower child is accepted once. |
| 4.3 | Sam's hot key leaks; cold root bumps the policy epoch. | Attacker's validly signed envelope rejected at the border; the earlier hold still settles; a lagging watermark gives INDETERMINATE and stops. |
| 4.4 | Rogue host signs a checkout observation contradicting the co-signed one. | Evidence → validators' decision record → bond frozen → 100 forfeited in a later block, never before the record. |
| 4.5 | Sham buyer and seller lock 10,000 for 60 days and breach on day 59. | Buyer recovers 10,067.330305 (all of the lock). The pair loses 66.657639, exactly what an idle control pair loses. No shelter. |
| 4.6 | AI training on the consult-only module; citing it without a consented quote. | DENY; zero fee postings. Redistribution also DENY. |

The scripted story is budgeted at no more than 9 blocks and 6 on-stage cold-root signatures;
a test asserts both counts.

## Departures from the brief and the spec

| Brief | Spec | PoC |
|---|---|---|
| SLH-DSA-128s/128f; FrodoKEM | candidate tiers are 256s, 256s with ML-DSA-87, ML-DSA-65 (p.442); KEM "such as" ML-KEM (p.444) | the brief's suites, NIST category 1, below every candidate tier; plain HTTP between containers; no post-quantum-security claim |
| "PQ blockchain", validators | no native chain (p.71); SQL ledger; issuer checkpoints | SQL journal + blocks signed 2-of-3 by local validators; issuer finality only |
| OmniRoot = Merkle root of events | OmniRoot commits to visibility compartments (p.242); history root separate | `history_root` cumulative over events; `omniroot` uses the p.242 encoding over ledger sub-state roots chosen by the PoC |
| "Decision #183", `VOUCH-HOLD/1.1` | do not exist (register ends at DEC-182) | named a PoC extension; never cited as spec |
| Holds, bonds, escrow decay | SYS-009 (p.158) excludes escrow, disputed funds, payables, reserves | decays them as the brief asks; the demo ledger contravenes SYS-009; the spec's function is tested standalone only |
| Closed-form index; integer shares | — | iterated index and `{booked, ref}` (the closed form is path-dependent; literal shares leave holds one unit short) |
| 2% to commons | audit or clearing by default (p.143) | commons only under an accepted tariff in the pinned terms; accounts carry the brief's names as fixture labels |
| Watchtower slashes, superlinear | finding before forfeiture (SYS-020, p.163); no watchtower in the spec | evidence → verified decision record → freeze → forfeit; quadratic schedule from pre-accepted bond terms; appeal is a recorded field with no process |
| `believed=False` | no such flag; status is derived | derived status |
| Sub-agent mandate chains | not in v5.3 | labelled extension |
| One 600 KNC mandate; nine fields; three actions | 19-field sketch (p.555) | one mandate per booking (600 cannot fund 500.39 then 410.32); spec's field names with an alias table; mandate 1 adds a zero-value observe action for the co-signed checkout |
| Five principals, each with a hot key | — | the two upstream labs are cold-root-keyed payee accounts that sign their acceptance at seed; they run no agent |
| Epoch "kill switch" | no network-wide kill switch (CRY-032, p.449) | a per-account policy-epoch bump |
| `./run/signer.sock`, mode 0600 | process, credential and IPC separation (CLI-001) | three sockets per signer on a named volume, 0660, distinct uids, peer uid checked |
| Pure-Python `slhdsa` fallback | — | none: liboqs is compiled into the image and services fail closed |
| Independent rival client | CLI-020, CLI-024 need an independent implementation (pp.370–371) | same runtime plus an independent verify-only checker; CLI-020/024 stated as unmet |
| Door code "to the booked guest" | a shared static code cannot claim person-bound access (p.279) | labelled static, not person-bound |
| Injection "blocked" | harmful in-scope actions remain possible (DEC-110, p.62) | out-of-mandate actions are blocked; the limitation is stated |
| KNC | "working name" (p.586) | valueless fixture credit |
| `make test` and `make demo` under 60 s | — | fast tier and the story on a running stack; build and start-up reported separately |
| One dashboard on :8080 with drill buttons; Tailwind or React | — | GET-only inspector on 8080; buttons on 8084; htmx |
| Flat layout; root `Dockerfile`; bare `pytest` | — | three-plane layout (your instruction); per-plane Dockerfiles; root `docker-compose.yml` only includes the per-plane files; tests run in containers |
| "wwaaa-client"; "conformance suite"; Mozilla review | WWAAA names the spec's edge application (p.326) | names kept; no profile, conformance or affiliation claim |

## Build: milestones, waves and parallel agents

Milestones are gates. Later acts are built in parallel lanes from the foundation onward, but
a lane merges only after the gate before it is green, and a red later-act package never blocks M1.

| | Gate | Must be true |
|---|---|---|
| M0 | Foundation | repo, base images, liboqs smoke test, measured signing times, contracts frozen as code, topology smoke test, static boundary checks with canaries, an executable Act 1 acceptance test (still failing) |
| M1 | **Act 1 on a phone-sized screen** | mandate → discovery → quote → draft → gate → signer → hold → sealed door code → checkout → block; lost-ack reconcile; listing and quote stored as Episodes, terms and hold promoted to State, the booking's bill of materials on the receipt; boundary rules 1–12, 14, 15 green; pages pass the 375 × 812 check |
| M2 | Act 2 | module published with its SPINE-BOM, Episode → Procedures with owner approval, the 70/28/2 split in one block, publisher page |
| M3 | Act 3 | partial dispute, bundle export, writer fence, rebind, Nomad imports and resolves through its own UI; rule 13; second verifier agrees |
| M4 | Act 4 | six attacks in pytest and from the control page |
| M5 | Hardening | timing, honesty audit of every document claim, mobile audit, optional profiles |

How the agents work:

- Each wave is one workflow run. Each work package is one agent in its own git worktree on
  branch `wp/<ID>`, given its owned paths, the frozen contracts and a done-check command.
  `OWNERS.json` maps every path to exactly one package; a check rejects edits outside it.
- **Wave 0 freezes contracts as code before fan-out:** JSON Schemas, the OpenAPI snapshot
  (generated from declared routes whose bodies are still stubs), the name, tag, action-kind
  and reason-code registries, the service manifest, golden numbers, test vectors, import
  contracts. One steward owns frozen files; a package that finds a defect files a change
  request and carries on behind an expected-failure marker; changes are additive.
- Work-package agents never build images or start the stack. They run `make wp WP=<ID>`
  (their tests in the gate's base image, no network). Only the integrator (me) merges, builds
  and runs gates. Limits for a 4-core development machine: 8 authoring agents, 3 test containers, 1 stack.
- At each gate, read-only reviewer agents attack the result (boundaries, crypto, money,
  honesty, mobile UI) before the milestone is called done.
- **Parallel sessions (your request).** Nothing can be built while this plan is unapproved.
  On approval this session creates the repository and runs Wave 0. Two pieces that depend
  only on public standards start at once in their own sessions and worktrees: the second
  verifier's primitives, and the money maths with the golden-number generator. When M0 is
  tagged, one session per lane starts (Act 2, Act 3, Act 4, documents and honesty audit)
  while this session drives the Act 1 path and integrates. Every session works on its own
  branch with its own files, commits locally, never builds images or starts the stack, and
  shares the limits above; I check each result before merging it.

| Wave | Packages (in parallel) | Ends with |
|---|---|---|
| 0 | repo skeleton, base images and Makefile · contracts as code · crypto module and benchmark · edge proxy, volume init and topology smoke · static boundary checks and canaries · Act 1 acceptance test | M0 |
| 1 | demurrage index and holds · mandates and gate · SPINE store and BOM · signer daemon · SDK · compose files and bootstrap | package checks |
| 2 | envelopes and terms · sealed delivery · journal, blocks and quorum · host app (Act 1 screens) · guest app and proposer (Act 1 screens) · owner console and cold device · scenario runner and control page | package checks; apps pass on a recorded stub node |
| 3 | agent node (API, border, event feed, memory service) · sequencer and validators · inspector · Act 1 scripted story · runtime boundary probes | **M1** |
| Lanes, from M0, merged in order after M1 | Act 2: fee allocator, promotion flow, oracle app and publisher page · Act 3: bundle, writer fence, dispute operations, Nomad app, second verifier · Act 4: watchtower and bond operations, child mandates, epoch bump, red-team actor, drill buttons | M2, M3, M4 |
| 5 | documents and register, honesty audit, timing, mobile audit, `lan` and `ollama` profiles | M5 |

## One-time downloads (`make setup` only)

Versions were researched on 2026-12-17; `make setup` re-checks each, pins by hash and records
them in `deploy/versions.env` and lock files.

| Item | Version | Licence |
|---|---|---|
| Base image `python:3.12-slim` (already cached here; pinned by digest) | `sha256:423ed6ab…` | PSF / Debian |
| Debian build packages, builder stage only: compiler, cmake, ninja | distribution | various |
| liboqs source | 0.17.0, commit `53cad902…` | MIT |
| liboqs-python | 0.17.0 | MIT |
| rfc8785 · cryptography (ChaCha20-Poly1305 only) | 0.1.4 · 51.0.1 | Apache-2.0 · Apache-2.0/BSD |
| fastapi · starlette · uvicorn · httpx · pydantic · jinja2 · anyio | 0.168.1 · 1.10.0 · 0.58.0 · 0.29.0 · 2.14.4 · 3.1.6 · 4.16.0 | MIT / BSD |
| Test and lint only: pytest · hypothesis · import-linter · ruff · an OpenAPI model generator | 9.2.0 · 6.177.1 · 2.18 · pinned at setup | MIT / MPL-2.0 / BSD |
| htmx, one vendored file with integrity hash | 2.0.11 | 0BSD |
| NIST ACVP FIPS 205 signature-verification vectors (a vendored subset) | ACVP-Server v1.1.0.42 | public domain |

## Verification

- `make doctor` (first): ports free, subnet free, Docker memory, cached base image.
- `make setup`: builds images, prints the liboqs self-test and `make bench` timings.
- `make test`: static boundary checks, protocol tests in the protocol image with no network
  (real crypto, real signer subprocess over a Unix socket), each app's tests in its own image.
  A counter caps slow signatures; the run is timed against 60 s.
- `make test-stack`: brings the stack up, waits for health, runs the runtime boundary probes
  and the acts and attacks against real containers.
- `make demo`: resets, then runs the timed story; ends with `make audit` (every signature
  re-verified, every transaction sums to zero); prints stack-ready and story seconds.
- `make boundaries`: all fifteen rules, each with its planted violation.
- **By me in the built-in browser at 375 × 812**, at M1 and every later gate: each page loads
  with no horizontal scroll and no external request; walk the Act 1 flow by hand (approve
  mandate on the owner console, book on the guest app, release on the host app); check the
  inspector shows the block and that its verify button fails on a tampered copy.
- Each gate ends with the reviewer agents' findings resolved or recorded in the register.

## Settled at the first gate (M0), before anything is built on top

| Question | Measured by | If it fails |
|---|---|---|
| 128s and 128f signing time, alone and three at once | `make bench` in the image | fewer blocks (fold to 8), overlap cold-root signing with block rounds, optimised liboqs build; switching validators to 128f only after asking you |
| Unix socket on a named volume, peer uid across containers, read-only socket mount | topology smoke | tmpfs-backed volume; read-write mount |
| Volume ownership for non-root services | topology smoke | root `vol-init` one-shot with only CHOWN |
| Per-holder key generation and the genesis handshake | topology smoke | one network-less ceremony one-shot, recorded as a limitation |
| Edge proxy publishing; internal networks give no route out; per-interface listeners | probes | named in `LIMITATIONS` with the smallest working alternative |
| `*.localhost` names inside containers and in the browser | probes | plain `localhost:<port>`; owner console on `127.0.0.1` |
| Compose `include`, `up --wait` with one-shots | smoke | one-shots run from `make setup` |
| Cold start time and idle memory of the stack | `make up` | fewer always-on containers per profile |

## Reference

**Design notes.** Planning produced 9 research reports, 22 design appendices, 5 audits, 9
reviews and 6 reconciled reference tables (names and constants; services, networks, volumes
and images; interfaces; work packages; test matrix; the acts step by step). They sit in the
planning journals and are committed to `docs/design/` in Wave 0. Authority runs: this plan,
then the six reconciled tables, then the appendices. The appendices disagree with each other
in places; the contract steward's first job is to turn the reconciled tables into schemas,
registries and the manifest, applying the rulings below, and no package starts before that.
When this plan was submitted, two of the six tables (names; test matrix) were finished and
read; the other four were still being written by background agents. I read them before
Wave 0 freezes anything, and anything in them that contradicts this plan loses.

**Rulings that override anything else in the notes**

1. Ports 8080–8085 and 8088 (not 8090), all from `.env`; each page listens on its published
   number and has its public hostname as a network alias, so scripted users use the same URLs.
2. No image contains both planes. App tests run in a never-deployed `test` stage of each app
   image against a recorded stub node that lives under `tests/`. The fast tier drives the
   protocol through the Local Agent API in-process with fixture drafts.
3. Manifests and ownership files are JSON (`deploy/services.manifest.json`, `OWNERS.json`),
   because host-side tools may use only the Python 3.9 standard library and the docker CLI.
4. Validators sit on their own `ledger` network with the sequencer; nodes cannot reach them.
5. Per-holder key generation with a secret-free `bootstrap`; socket volumes are tmpfs-backed
   with uid, gid and mode options; `vol-init` handles the rest.
6. Money: Appendix V's numbers; a hold with a frozen slice is settled around the slice (no
   re-tranche operation); the fee split is part of the settlement transaction; commons leg is
   `max(0, fee − demurrage)`; clock advances are zero-posting ledger events.
7. Dispute resolution in Act 3 is a disposition signed by both parties within the limits the
   pinned terms set; the protocol checks signatures and limits, the apps decide.
8. Mandate 3 includes dispute and export actions, so the dispute needs no extra cold-root
   approval. Red-team personas' mandates are issued at seed. The leaked key in attack 3 is a
   second enrolled delegate generated by the red-team actor; no key ever leaves a signer.
9. Fast-tier tests that need many blocks use a labelled test profile with 128f block
   signatures (real SLH-DSA, faster parameter set); a fixed golden chain and the whole stack
   tier and demo use 128s. Test output states which profile signed what.
10. The exit drill's button fences the first client and exports; the fenced node then exits
    on its own, and `make demo` stops the rest from the host. No container gets `docker.sock`.
11. Wall-clock limits are enforced only by the Makefile around whole runs, never inside tests.
12. Reason codes, action kinds, digest tags and stage names each have one registry file; the
    brief's seven action names are kept verbatim and joined by a small set of generic
    provider-side kinds; the brief's scenario strings (listing title, module title and
    address, waiver label, injection text) live in `scenarios/fixtures/` and are asserted
    byte for byte.

**Frozen names (short form)**

| Thing | Value |
|---|---|
| Decisions | `ALLOW`, `DENY`, `INDETERMINATE`; sub-state `NEEDS_APPROVAL`, `PENDING`, `STALE` |
| Operation stages | `DRAFT`, `ELIGIBLE`, `RESERVED`, `DISPATCHED`, `UNKNOWN`, `CONFIRMED`, `SETTLED`, `DENIED`, `EXPIRED` |
| In-network ports | Local Agent API 7100 (app network), WWAP border 7000 (mesh), sequencer 7200, validators 7300 |
| Signer sockets | `/run/wwaa/{delegate,adjudicator,kem}.sock` |
| Ledger operations | `ISSUE_FIXTURE`, `BOND_POST`, `BOND_RELEASE`, `HOLD_OPEN`, `HOLD_SETTLE`, `HOLD_RELEASE`, `HOLD_REFUND_BREACH`, `HOLD_FREEZE_SLICE`, `HOLD_DISPOSE`, `DEMURRAGE_SWEEP`, `BOND_FREEZE`, `BOND_SLASH`, `BOND_UNFREEZE`; zero-posting `CLOCK_ADVANCE`, `DECISION_RECORD`, `POLICY_UPDATE` |
| API capabilities | `read`, `draft`, `ingest`, `sealed.open` |
| Make targets | `doctor`, `setup`, `bench`, `up`, `down`, `web`, `demo`, `test`, `test-stack`, `boundaries`, `audit`, `wp`, `contracts-check`, `docs-check`, `logs`, `clean` |

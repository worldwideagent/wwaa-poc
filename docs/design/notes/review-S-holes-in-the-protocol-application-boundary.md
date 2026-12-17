## Review S - Holes in the protocol/application boundary

**Verified (read in PDF):** pp. 127, 271, 279, 366-371, 377-378, 496, 555, 559, and RGT-005 to RGT-008 on pp. 108-109. Docker docs confirm `internal: true` is externally isolated, bridge networks are mutually isolated, and Compose has a top-level `include`.
**Not verified:** browser cookie scoping across ports, `*.localhost` resolution, and any runtime behaviour (no code exists, no containers run).

### Findings

| ID | Sev | Leak or unenforced claim | Scenario example | Smallest fix |
|---|---|---|---|---|
| S-01 | blocker | Node serves the Local Agent API and the WWAP border; nothing says they are separate listeners or that callers authenticate. | host-node reaches guest-node over mesh and posts a DraftIntent as Sam. | Two listeners: API bound only to the `app-<p>` interface, border only to mesh. Per-app bearer token on the API. |
| S-02 | blocker | One shared `edge` network joins every app, the inspector and the owner console. | wwaaa-client-app posts straight to owner-console:8090, or to openstay-host-app, bypassing WWAP. | One publish network per UI service (`edge-guest`, `edge-console`, ...). No network shared by two UI services. |
| S-03 | blocker | Approval surface and untrusted apps share the browser host 127.0.0.1; an app page can cross-post an approval [spec p.368, CLI-009]. | Guest app page auto-submits a form approving the E to E+1 bump or a wider mandate. | Distinct hostnames (`owner.localhost`, `guest.localhost`), Origin check, CSRF token, per-approval code shown only on the console. |
| S-04 | blocker | Undefined who builds Terms and computes `term_cid`. Apps have no canonicaliser, but stdlib `hashlib` has SHAKE256, so "no crypto in apps" is not enforced. | Host app hashes its own quote and drifts from the node's digest. | App submits `TermsDraft`; node canonicalises, hashes and signs. Terms = closed `protocol_terms` + digest-bound opaque `app_terms`. |
| S-05 | blocker | Repo root as build context, or a shared base image, puts protocol code in app images. | `COPY . .` ships `wwaa_core` and liboqs into nomad-client-app. | Separate Dockerfiles; app `FROM python:3.12-slim` only; context limited to `apps/<x>` + `sdk/`. |
| S-06 | blocker | Scenario runner has no container, plane or network; "first client is stopped" from a button implies a mounted docker.sock. | Act 3 button stops wwaaa-client-app. | Add `scenario-runner` on a third "harness" plane. Stopping is a host-side make target; the runner only requests the writer fence. |
| S-07 | major | Stay stages, damage hold and waiver become protocol states or fields. | `damage_hold_waived: true` in a wwap schema; `CHECKED_IN` in a node state machine. | Protocol knows only `holds[]` {id, amount, release_rule, window}, workflow stages [p.431] and payment states [p.275]. The waiver is a different `term_cid` with one hold line fewer. Stay stages [p.279] live in apps. |
| S-08 | major | CompletionPredicate evaluated by untrusted app code whose boolean moves money. | turnover-oracle-app returns `true` and 100 KNC is released. | Oracle returns an unsigned result draft to maya-node, which signs `PredicateResult`. Protocol checks only signer = `decision_authority` and digests = pinned [p.559]; never reads decibels. |
| S-09 | major | Fee-split seam: weights or beneficiaries hard-coded in protocol. | `0.70`, `acoustic_lab` in `vouch.py`. | Generic largest-remainder allocator over a signed royalty-policy object; weights live in fixtures [p.127]. |
| S-10 | major | Apps need crypto they cannot have: sealing, telemetry hashing and signing. | Host app must seal the door code and sign checkout telemetry. | Node endpoints: `seal(recipient, opaque_bytes, term_cid)`, `digest(bytes)`, `OBSERVE` draft. KEM secret held in the signer (`decap` op). Field name `sealed_payload`, not `door_code`. |
| S-11 | major | Webhook: node unauthenticated to app; forged webhook injects content. | Forged "hold locked" makes the host app release the code. | Webhook is a contentless poke; app pulls events from the node inbox through the SDK. |
| S-12 | major | Discovery has no home; an index on mesh would carry rental fields. | `amenities`, `region` columns in a protocol directory. | No index service. host-node serves generic offers with opaque `app_synopsis`; data-scope labels are namespaced strings (`openstay:region.coarse`) compared by set inclusion only. |
| S-13 | major | Red-team 4 needs the watchtower to understand checkout time, against the fixed mechanical predicate. | Telemetry proof versus co-signed receipt. | Terms declare opaque `observation_slot` ids. Slash coordinate = (key, term_cid, slot); only digests are compared. |
| S-14 | major | Trusted surfaces render app text. | Listing title styled as a fake "Approved" row on the approval card; inspector with rental templates. | Card built from canonical action bytes [p.368, CLI-011/012]. App labels escaped, bounded, in a marked untrusted box. Inspector shows `app_terms` as raw JSON. |
| S-15 | major | Domain words in protocol enums. | `CLEANING_SCHEDULE_ONLY` as an action. | Closed generic `action_kind`; narrowing via namespaced `purpose_rules` and `data_scope`, intersected on sub-delegation [RGT-005/007]. |
| S-16 | major | `scenarios/` mixes narrative and `wwaa_core` users; the inspector "only reads" yet has action buttons. | Narrative code signs an envelope "for convenience". | Split `scenarios/narrative` (SDK and HTTP only) from `scenarios/redteam` (own keys, own image). Inspector links to the runner's origin; its routes are GET-only. |
| S-17 | minor | Budget, carry and split maths repeated in UI or SDK. | Guest template computes `600 - (400 + C_0 + 10)`. | Node returns budget breakdown and all-in preview. SDK `Money` has no arithmetic; SDK models generated from the OpenAPI snapshot. |
| S-18 | minor | One test venv and one compose file hide leaks. | App test passes only because `wwaa_core` is installed alongside. | App unit tests run in app images. `compose.protocol.yml`, `compose.apps.yml`, `compose.harness.yml` joined by `include`. |

### BOUNDARIES.md rules and enforcing checks

| # | Rule | Automated check |
|---|---|---|
| 1 | `protocol/` imports nothing from `apps/`, `sdk/`, `scenarios/`. Apps import only themselves and `wwaa_app_sdk`. SDK imports stdlib, httpx, pydantic. | Import-graph test (import-linter or AST script) in `tests/boundary`. |
| 2 | App images hold no protocol code or PQ library. | In each app container: importing `oqs`, `wwaa_core`, `wwaa_ledger` fails; `pip list` equals allowlist; Dockerfile `FROM` lint. |
| 3 | No domain vocabulary in `protocol/` or `sdk/`. | Denylist grep (openstay, stay, door, clean, damage, turnover, decibel, heating, cast names) over code and schemas. |
| 4 | Apps never hash, canonicalise, sign or seal. | AST lint bans `hashlib`, `hmac`, `cryptography`, `oqs` in `apps/` and `sdk/`. |
| 5 | Ledger effects depend on `protocol_terms` only. | Property test: mutate `app_terms`, `term_cid` changes, postings identical. Unknown key in `protocol_terms` is rejected [CLI-015]. |
| 6 | Money figures come from the node. | `Money + Money` raises TypeError. Stack test compares every UI amount with node API values. |
| 7 | Topology is declared and closed. | Parse `docker compose config`: plane label on every service; signers `network_mode: none`; signer volume mounted by exactly two services; no docker.sock; ports on 127.0.0.1. Runtime TCP probe matrix equals the committed allow-matrix. |
| 8 | API and border are separate and authenticated. | From a mesh peer the API port is refused; no token gives 401; unsigned envelope gets problem+json. |
| 9 | Signer is called only after broker ALLOW. | Signer audit counter: zero calls in every DENY and INDETERMINATE fixture. Only one module imports the signer client. |
| 10 | Trusted UIs render canonical bytes; app text is data. | No `safe` filter or `Markup` in protocol templates. Spoof fixture (HTML, bidi, control characters) renders escaped. Cross-origin POST to console gets 403. Inspector routes GET-only. |
| 11 | Wire contract is the committed schema. | OpenAPI snapshot diff; SDK regenerated and diffed; `additionalProperties: false` outside `app_terms` and `app_payload`. |
| 12 | Harness is a third plane. | `scenarios/narrative` imports no `wwaa_core`. Red-team container mounts no signer volume and holds only its own keys. |

### OPEN RISKS
- Non-internal publish networks give app containers internet egress (including the AI proposer); blocking it needs an edge proxy container or host firewall rules, not yet designed.
- The denylist (rule 3) catches words, not concepts; a generic-looking field can still encode rental semantics, so schema changes need human review.
- CLI-015 [p.369] conflicts with opaque `app_terms`: the node cannot prove that an app payload carries no economic meaning; rule 5 only proves the ledger ignores it.
- The node sees door-code plaintext when sealing; acceptable for a principal's own runtime but must be stated in the limitations document.
- S-13 requires the rogue host to have signed both conflicting observations at one slot; if the receipt is signed by the guest only, there is no mechanical predicate and no slash, so the Act 4 script must be written accordingly.

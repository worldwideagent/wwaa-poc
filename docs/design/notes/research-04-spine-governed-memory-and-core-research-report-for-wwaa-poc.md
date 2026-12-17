# SPINE governed memory and Core: research report for wwaa-poc

Source PDF: `<local-path>`. No page I read tried to instruct the agent.

## 1. What SPINE is

SPINE is "the five-class governed memory model: State, Procedures, Invariants, Notes and Episodes" [spec p.585]. SPINE-2.0 owns memory, revisions, provenance and local admission [spec p.34]. The brief's five names are right, but the spec calls them **classes**, not compartments.

| Class | Contents | Authority rule [spec p.85, p.328] |
|---|---|---|
| State | Typed facts and approved decisions; immutable revisions plus a current head | Only a privileged promotion advances a head; scope and expiry stay binding |
| Procedures | Versioned recipes; candidate -> canary -> stable | Release gate is separate from runtime permission; rollback is recorded |
| Invariants | Versioned policies constraining promotion and action | Policy-owner workflow only; evaluated in the authoritative write path |
| Notes | Explanation and synthesis on named branches (`auto/*` drafts) | Explicit merge proposal and accepted merge only |
| Episodes | Observations, received answers, tool results, decisions, withdrawals, evaluations | Append-only; "Storage does not imply acceptance" |

- **Principals:** at least ingress, adjudicator, policy administrator, projection workers and clearing poster. Ingress cannot write State heads, Procedure releases or Invariants. "A model can propose a promotion; only the adjudicator commits it" [spec p.85].
- **Who may promote State:** "a human or authorized deterministic rule" [spec p.328].
- **Core rules:** CORE-02 says external content enters as evidence only; CORE-03 says corrections append; CORE-04 covers operation key plus digest [spec p.37].
- **Identity fields:** opaque object ID and immutable revision ID scoped to the tenant, canonical payload digest, schema version, authoring principal, classification, purpose, license, policy revision, supersession links [spec p.86].
- **Episode source fields:** source location, content digest, extractor, compartment [spec p.328]; for web input, fetched URI, capture time and rights metadata [spec p.331].
- **Three time axes:** valid time (an interval), observation time (the source's claim) and record time (the authority's commit) [spec p.86]; field names are `observation_time`, `valid_time`, `record_time` [spec p.36]. WWAAA adds a captured/ingested time, and "keep unknown values unknown" [spec p.328, p.477]. Ordering uses local stream positions, not clocks [spec p.86].
- **Edges:** `DERIVED_FROM`, `SUPPORTS`, `CONTRADICTS`, `SUPERSEDES`, `INVALIDATES`, each with a materiality of essential, corroborating, background or execution-only [spec p.86].
- **Status vocabulary:** "Captured evidence; evaluated; promoted; stale/retracted" [spec p.47]. There is no believed/approved boolean; the spec says "Avoid a universal verified=true flag" [spec p.36].
- **Promotion checks:** the evaluator checks schema, signature bindings, purpose, classification, temporal validity, conflicting evidence and required tests. Its decision references the exact source Episode, target object, expected head revision and invariant versions [spec p.87].
- **Promotion transaction** (pseudocode `promote(command, identity)`) [spec p.469]:
  - authorize, then `claim_operation_key(key, digest)`;
  - lock the head and the dependency-status fences, then `require_expected_head`;
  - recheck policy, then append the revision and decision and advance the head;
  - allocate an ordered tenant position, then write outbox events.
- **Concurrency:** same key and digest returns the same result; same key with a different body is rejected [spec p.87]. The error is `REVISION_CONFLICT` (409/412) [spec p.470]. Neither a paid receipt nor a high reputation score waives the checks [spec p.87].
- **Retrieval:** approved and eligible memory by default; a research query may return quarantined Episodes with "source and trust status as data" [spec p.85].
- **Withdrawal:** names issuer, exact revision, reason, effective time, replacement and notification sequence. Descendants become stale, not false, and nothing is erased [spec p.90]. The error is `PROVENANCE_WITHDRAWN` (409) [spec p.470].
- **SPINE-ORIGIN/1.0:** an immutable origin sidecar of salted feature commitments bound to a revision and extractor; "no sixth SPINE memory class" [spec p.91, p.94, p.487]. It is out of scope for a minimal PoC [my proposal].
- **SPINE-ATTEST/1.0:** optional scoped issuer statements. ATT-004 says incoming statements enter through the normal evidence and promotion path and "cannot promote State, amend an Invariant or authorize an action" [spec p.386]. Record: `attestation_statement = {profile: "SPINE-ATTEST/1.0", statement_id, issuer_set, predicate, observation{observed_from, observed_until}, issued_at, valid_from, valid_until, ...}` [spec p.562].
- **"Memory kernel":** appears once, in passing [spec p.10]. It is not a defined component.
- **API shape:** `POST /spine/v1/episodes` or `/promotions`, "separate ingress-only and privileged local operations" [spec p.101].

## 2. "The spine bom memory"

BOM is real spec vocabulary, not a speech slip.

- **Definition:** SPINE-BOM is "an answer's declared, versioned bill of materials and its completeness limits" [spec p.585]. The field guide says the same [site https://thehigherintelligenceagency.com/field-guide/glossary/].
- **Bound fields** [spec p.224]:
  - answer and manifest digest;
  - observer, topic and score policy;
  - evidence-graph root and timestamp;
  - depth, node/edge limits and cycle rules;
  - unknown and revoked dependencies;
  - a completeness label: complete-for-declared-closure, truncated, missing witness or unknown source.
- **On the wire:** `dependency_manifest_digest` in `wwap.attested-answer` [spec p.463]; `bom_revision_digest` in `royalty_payload` and `ForeignBOMStub` [spec p.571].
- **Royalty link:** royalties bind "the actual service/use receipt, immutable SPINE-BOM revision, royalty_policy_digest" [spec p.416].
- **Limits:** a BOM edge grants no rights or royalty by itself [spec p.86, p.98, p.237]. BDR-006: a growing BOM cannot re-levy upstream percentages on the same gross [spec p.175]. Corrections append a superseding manifest [spec p.98].
- **No hits** for SBOM or AIBOM.
- **Best reading:** the user means SPINE memory plus its SPINE-BOM dependency manifest. That is exactly what Act 2 needs: the checkout result's BOM names the turnover_oracle revision, and the 70/28/2 split binds to that BOM revision [my proposal].

## 3. Core

- **Site:** Core is "a memory of your own for your helper", status Live and free; "Virideon is one company that helps people and organizations build on Core" [site https://thehigherintelligenceagency.com/progress/]. The only links are Discord and virideon.ai/core.
- **virideon.ai/core:** a marketing page ("Virideon Core: give AI the business context it is missing"). New evidence "Establishes / Reinforces / Supersedes / Contradicts" a maintained current state with history and sources attached. Deployment is "cloud, private, self-hosted, or air-gapped", and the call to action is a "Request a Pilot" form [site https://virideon.ai/core].
- **Nothing to integrate with:** I found no public repository, API reference, file format, download or MCP server on the index, platform, how-it-works, pricing or company pages; `/api` now redirects to `/core`.
- **Spec:** "Virideon Core business context" is "supplied context, not results of an implementation audit" [spec p.428]; "exact service APIs ... require repository and runtime verification" [spec p.429].
- **Naming:** in the spec, "Core" means the P1 profile and Lean Core. The field guide says the nearest spec concept to the Core product is SPINE [site https://thehigherintelligenceagency.com/field-guide/glossary/].
- **Related interfaces:** WWAAA proposes a loopback "scoped MCP endpoint" (`mcp_bind = "127.0.0.1:7781"`), which is not released [spec p.326, p.476]. The site's own MCP endpoint (`/mcp`, with tools search, fetch and site_status) is a page lookup, not Core [site https://thehigherintelligenceagency.com/llms.txt].
- **Recommendation** [my proposal]: do not claim Core interoperability. Optionally mirror Core's four verbs as edge kinds (Establishes = new object, Reinforces = `SUPPORTS`, Supersedes = `SUPERSEDES`, Contradicts = `CONTRADICTS`) and say so in LIMITATIONS.

## 4. Storage guidance

- **Authority:** one ACID authority. PostgreSQL is the reference, with search engines as rebuildable projections [spec p.89]. Lean Core allows "One SQLite or PostgreSQL authority"; SQLite suits an embedded prototype (single-writer WAL) [spec p.350, p.351].
- **Tables:** "immutable revision, head, decision, provenance_edge, tenant_clock and memory_event tables", with expected-head updates and durable events in one transaction [spec p.465]. Add a transactional outbox [spec p.89].
- **Payloads:** store small immutable payloads in the database initially [spec p.351].
- **History:** not per-record hash chaining. The spec has a separate ordered history plus signed checkpoints: `spine.checkpoint` with `previous_checkpoint_digest`, `omniroot`, `history_root`, `history_size`, `covered_stream_position`, `status: "ISSUED_FINAL"` and `hash_suite: "sha256-spine-profile-v1"` (legacy) [spec p.464, p.104].
- **Equivocation:** `checkpoint_key = (issuer, log_namespace, branch_id, sequence)`; conflict means two authorized final statements with the same key and different roots [spec p.104].
- **Canonicalization:** RFC 8785; "Python json.dumps(sort_keys=True) is not a general JCS implementation" [spec p.93].
- **Privacy:** disclosure compartments are Private, Mesh and Public-advisory [spec p.329]. A local-only inference mode fails closed [spec p.329]. Blind low-entropy commitments [spec p.104]. Retention follows declared expiry while keeping audit references [spec p.37].
- **Export:** the active-state bundle, CLI-017 to CLI-020; an independent importer must fetch, verify, interpret and resume [spec p.370].
- **Demo target:** "one consult, one receipt, one promotion, one withdrawal and one restart" [spec p.351].

## 5. Receipts and disputes

- **Paired records:** "epistemic double-entry" keeps matching records on both sides, bound by request digest, answer digest, and receipt and allocation digests. The local record must distinguish sent, received, accepted and promoted [spec p.83].
- **Receipt shape:** `vouch.receipt` carries `receipt_id`, `request_digest`, `answer_digest`, `allocation_digest`, `status` [spec p.463].
- **Co-signing precedent:** in `wwap.logistics.custody`, "Both actors sign the identical canonical body digest"; a conflicting successor preserves both claims and blocks release [spec p.497]. "A co-signed receipt updates custody, not every possible damage claim" [spec p.78].
- **Disputes:** WWAP-DISPUTE/1.0 composes SPINE evidence. `CompletionPredicate` types are 1 DETERMINISTIC, 2 OPTIMISTIC and 3 ADJUDICATED; "a hotel stay" is named as a user; INDETERMINATE and partial outcomes must stay possible [spec p.377]. Holds cover only the implicated scope, DSP-005 and DSP-006 [spec p.378].
- **Telemetry:** DEC-38 says telemetry, counterparty observations and audits corroborate but can share failure [spec p.52]. DEC-75 says neither an append-only log nor a sensor proves ground truth [spec p.57].
- **Watchtower** [brief only]: the word is absent from the spec. The nearest support is the conflict rule [spec p.104] and the "conflicting finalized checkpoint signatures -> pre-agreed, mechanically testable breach rule subject to the incident process" row [spec p.225].
- **PoC mapping** [my proposal]: the guest stores the host's signed telemetry proof and the co-signed check-in/out receipt as Episodes. The watchtower may slash only on a Type-1 mechanical predicate, meaning two valid signatures over contradictory canonical bodies at one coordinate. Everything else becomes a dispute case.

## 6. Brief terms in the spec

| Term | Finding |
|---|---|
| Adjudicator | Found [spec p.85, p.87, p.342] |
| DraftIntent | Found, with record sketch [spec p.366, p.555] |
| Active-state bundle | Found [spec p.370, p.593] |
| Active policy epoch | Found; field `policy_epoch`. The camel-case "ActivePolicyEpoch" is not [spec p.596, p.576] |
| Border bond | Found [spec p.591] |
| KNC | Found, "Knowledge Commons Unit"; P1 boots without it [spec p.586, p.351] |
| term_cid | Found [spec p.593] |
| OmniRoot | Found, but as "a digest committing to permitted compartments" [spec p.585, p.242] |
| D-183 / Decision #183 | Not found; decisions run DEC-01 to DEC-182 [spec p.500] |
| VOUCH-HOLD/1.1 | Not found |
| Watchtower | Not found |

## 7. Minimal SPINE data model [my proposal, spec-anchored]

**Storage:** SQLite in WAL mode with one writer process (the adjudicator service).

**Tables**
- `revision(tenant_id, object_id, revision_id, class, kind, schema_version, payload_jcs, payload_digest, authoring_principal, compartment, purpose, license, policy_revision, valid_from, valid_until, observed_at NULL, captured_at, recorded_at, stream_position, source{issuer, envelope_digest, signature_ref, uri, extractor}, taint)`, insert-only.
  - `class` is one of STATE, PROCEDURE, INVARIANT, NOTE, EPISODE.
  - Episode `kind` is one of observation, received_answer, tool_result, decision, withdrawal, evaluation, draft_intent, receipt.
- `head(tenant_id, object_id, current_revision_id, version)`, updated by compare-and-set only.
- `decision(decision_id, op_key, request_digest, source_episode_ids, target_object_id, expected_head, invariant_versions, checks_json, outcome, adjudicator_id, new_revision_id, commit_token)`.
- `provenance_edge(from_rev, to_rev, type, materiality)`.
- `tenant_clock(tenant_id, next_position)`.
- `memory_event(position, event_type, body_digest, prev_event_digest)`, where the hash chain is my addition.
- `operation(op_key, request_digest, result)`, `outbox`, and `status_fence(revision_id, invalidated_by)`.
- `bom_manifest(answer_digest, manifest_digest, deps[], unknown[], revoked[], limits, completeness_label)`.
- `checkpoint`, with the fields from [spec p.464].

**State machine** (status is derived from appended events, never updated in place)
- Episode: `CAPTURED -> (QUARANTINED | EVALUATED) -> (PROMOTED_AS_EVIDENCE | REJECTED)`.
- Approved revision: `CURRENT -> STALE` on withdrawal of a dependency, then `REVALIDATED` (new revision) or `RETRACTED`; `SUPERSEDED` when the head advances.
- Procedure: `candidate -> canary -> stable`, plus rollback.

**Invariants to test**
1. An ingress credential cannot write `head`, Procedures or Invariants; an injected listing instruction causes no State-head change [spec p.85, p.347].
2. A proposer may submit a promotion proposal; only the adjudicator principal commits it [spec p.85].
3. Two promotions on one expected head give exactly one success and one `REVISION_CONFLICT` [spec p.87, p.470].
4. 100 identical operation keys give one effect; the same key with a changed body is rejected [spec p.347].
5. A withdrawal committed between evaluation and promotion is caught by the fence [spec p.348].
6. A withdrawal marks descendants STALE and leaves history bytes unchanged [spec p.90].
7. Default queries exclude unpromoted Episodes; research queries return them with source and status [spec p.85].
8. A receipt, a reputation score or an attestation signature never promotes [spec p.87, p.386].
9. A State record cannot authorize a spend (CLI-T01); the model cannot clear taint by asserting `trusted=true` [spec p.556, p.367].
10. The three times are stored separately; an unknown `observed_at` stays NULL; an A-B-A recapture creates new Episodes [spec p.477].
11. The equivocation predicate is true only for the same `checkpoint_key` with different roots [spec p.104].
12. Restart and replay reproduce heads, the chain and cursors [spec p.347, p.351].
13. The BOM completeness label is never "complete" when `unknown[]` is non-empty [spec p.224].

## CONFLICTS (brief versus spec)
- **"Compartments":** the brief uses it for the five classes; the spec uses "compartment" for Private, Mesh and Public-advisory [spec p.329] and for OmniRoot leaves [spec p.242].
- **OmniRoot:** the brief means a Merkle root over ledger events; in the spec it is a compartment commitment, and the event history is `history_root` [spec p.464].
- **"Not-believed" flag:** the spec has no such boolean and warns against `verified=true` [spec p.36].
- **Crypto profile:** the brief has SLH-DSA-SHAKE-128s/128f. The spec's candidate tiers are SLH-DSA-SHAKE-256s and ML-DSA [spec p.442], with "SHAKE256 with 512 output bits" for new roots [spec p.441]. Lean Core uses "established signatures and SHA-256" [spec p.350].
- **Slashing:** the spec has no automatic watchtower slashing. A probabilistic failure "is not automatically a fraud proof" [spec p.225], and CLI-T10 expects demands for "automatic slashing/demurrage" to be refused [spec p.556].
- **Adjudicator roles:** the SPINE adjudicator (promotion) [spec p.85] is different from a dispute reviewer (ADJUDICATED) [spec p.377]. Keep them as separate roles.
- **Microroyalties:** a BOM or `DERIVED_FROM` edge alone creates no royalty [spec p.98]; 70/28/2 is a consultation template, not a default [spec p.587].
- **Missing terms:** D-183, VOUCH-HOLD/1.1 and "watchtower" are not in the spec.

## UNVERIFIED
- **Core's technical surface:** a web-search snippet described a Virideon `/api` page (deploys in your infrastructure, connects through MCP, access limited to design partners). That URL now redirects to `/core`, so I could not confirm it. I did not look at Discord.
- **Figures:** PDFKit does not extract figure text, so I did not read any state labels inside Figure 5 (promotion flow) or Figure 7 (withdrawal).
- **Pages not read in full:** p.488-489 (origin policies and jobs), the checkpoint glossary on p.592, and the Constitution.
- **Absence claims:** "not found" results rest on text search of the extraction; a hyphenation variant could hide a term.

Sources: https://thehigherintelligenceagency.com/llms.txt · https://thehigherintelligenceagency.com/field-guide/core-protocol/index.html.md · https://thehigherintelligenceagency.com/field-guide/glossary/index.html.md · https://thehigherintelligenceagency.com/progress/index.html.md · https://virideon.ai/core

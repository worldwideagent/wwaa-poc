## Appendix L - SPINE and SPINE-BOM store

Code lives in `protocol/wwaa_core/spine` and `spine_bom` (pure logic, DDL, status fold) and is hosted only by `services/agent_node`. One SQLite file per node, WAL, one writer thread, every write in `BEGIN IMMEDIATE` [poc; spec reference is PostgreSQL serializable, p.89]. Every key leads with `tenant` (the account anchor) [p.465]. Digests are SHAKE256-512 over tagged JCS; tags are `wwaa-poc/spine.{revision,event,decision,promotion_approval,bom,checkpoint,archive_manifest}/1` [poc].

### L.1 Tables

| Table | Columns | Mutability |
|---|---|---|
| `revision` | object_id, revision_id (= digest), class, schema, payload (JCS), author_principal, compartment, purpose, license_digest, policy_revision, supersedes, valid_from, valid_to, observed_at, captured_at, recorded_at, record_pos | immutable; UPDATE/DELETE triggers abort [pp.86, 465] |
| `head` | (object_id, branch) -> revision_id, head_seq | only `UPDATE ... WHERE revision_id = :expected` [p.87] |
| `decision` | kind (EVALUATE, PROMOTE, REJECT, RELEASE, WITHDRAW, REVALIDATE), source_revisions, target_object, expected_head, result_revision, invariant_revisions, outcome, owner_approval_digest, adjudicator_key_id, signature | immutable |
| `provenance_edge` | from_rev, to_rev, type (DERIVED_FROM, SUPPORTS, CONTRADICTS, SUPERSEDES, INVALIDATES), materiality (essential, corroborating, background, execution-only) | immutable [p.86] |
| `tenant_clock` | next_position, chain_head | bumped inside the writer transaction [p.88] |
| `memory_event` | position (contiguous), type, subject_rev, decision_id, prev_digest, event_digest = H(tag, prev_digest, JCS(body)) | append-only |
| `operation_key` | UNIQUE(principal, op_kind, idem_key), request_digest, result | result written once [p.87] |
| `status_fence` | revision_id -> CLEAR, INVALIDATED or UNRESOLVED; fence_seq | adjudicator transaction only; rebuildable from events [pp.87, 90] |
| `bom_manifest`, `bom_dependency` | manifest_digest PK; UNIQUE(bom_id, bom_revision) | immutable; a correction is a superseding revision [p.98] |
| `checkpoint` | `spine.checkpoint` fields: previous_checkpoint_digest, omniroot, history_root, history_size, covered_stream_position, ISSUED_FINAL, signature | append-only [p.464] |
| `outbox` | event_id, record_pos, payload, published_at | only published_at is mutable [p.465] |

- **Event types:** REVISION_APPENDED, EVALUATED, PROMOTED, REJECTED, PROMOTION_CONFLICT, WITHDRAWN, STALE_MARKED, REVALIDATED, BOM_DECLARED, CHECKPOINT_ISSUED, IMPORTED [poc].
- **Checkpoint:** history_root is a Merkle root over event digests with the leaf count bound and no duplicated last leaf [p.94]. The omniroot covers the Private, Mesh and Public-advisory compartment roots [pp.242, 329]. It is signed by the node hot key and carries issuer finality only [p.464].

### L.2 Classes and writers

| Class | PoC contents | Writer |
|---|---|---|
| Episodes | verified inbound envelopes (listing, quote, receipt, telemetry proof, module spec, withdrawal), tool results, DraftIntents, promotion proposals, evaluations, owner approvals | ingress, append-only; storage is not acceptance [p.85] |
| State | pinned terms (term_cid), booking and hold facts, mandates | adjudicator promotion against the expected head [p.328] |
| Procedures | Maya's turnover-verifier spec; candidate -> canary -> stable | adjudicator plus cold-root approval [user]; release gate is separate from execution permission [p.85] |
| Invariants | promotion, retrieval and BOM-limit policies | policy administrator (cold root on the owner console) only [pp.85, 328] |
| Notes | proposer summaries on `auto/*` branches | explicit merge by the adjudicator; off the demo path [p.328] |

### L.3 Principals and capabilities

| Principal | Capability | Enforcement [poc] |
|---|---|---|
| ingress (border, Local Agent API) | insert Episode revisions and their events | per-principal SQLite `set_authorizer` allow-list denies head, decision, fence and non-Episode classes |
| proposer (app or AI harness via SDK) | submit a proposal, stored as an Episode | same as ingress; the app-facing router has no commit route |
| evaluator (node, deterministic) | append evaluation Episodes | no head access |
| adjudicator (node writer) | commit decision, revision, head and fence | decision signed with the adjudicator key (SLH-DSA-128f) over its own socket `adjudicator.sock`; that signer signs only `spine.decision` bodies, and for Procedures only when a valid cold-root approval over the same proposal digest is attached |
| policy administrator (owner console) | activate Invariants | cold-root signature (128s) |
| reader | SELECT | read-only connection |

A head whose PROMOTED event lacks a valid adjudicator signature is reported invalid by any verifier.

### L.4 Promotion transaction [pp.87, 469]

1. Outside the transaction, the evaluator checks schema, signature bindings, purpose, compartment, temporal validity, CONTRADICTS edges, BOM completeness and fixture replay (the Procedures canary), then appends an evaluation Episode.
2. For Procedures only, the owner console renders target revision, expected head, changes, sources, BOM digest and fee terms from validated bytes [p.330]; the cold root signs `spine.promotion_approval`.
3. The adjudicator builds the decision (source Episode, target, expected_head, invariant revisions, result digest) and has it signed, still outside the transaction.
4. `BEGIN IMMEDIATE`; authorize(adjudicator, tenant, promote).
5. Claim the operation key: same key and same digest returns the stored result; same key with a different digest returns 409.
6. Read the fences of the declared dependency closure, bounded by BOM limits; any INVALIDATED or UNRESOLVED fence denies.
7. Require head = expected_head; otherwise HEAD_CONFLICT, logged as PROMOTION_CONFLICT and never applied.
8. Recheck pinned Invariants heads, policy epoch and approval expiry.
9. Insert the revision, decision, edges (DERIVED_FROM the source Episode, essential) and BOM rows.
10. Advance the head by compare-and-set; allocate a position; append chained events and outbox rows.
11. Record the result; COMMIT; return {revision_id, commit_token, head_seq}.

### L.5 Derived status and time

`derive_status(revision, as_of_position)` folds `memory_event`. Precedence is retracted > stale > promoted > evaluated > captured.

| Status | Evidence |
|---|---|
| captured | REVISION_APPENDED only |
| evaluated | EVALUATED names it; pass, fail or quarantine is data |
| promoted | PROMOTED whose signed decision names it as source or result |
| stale | STALE_MARKED with no later REVALIDATED |
| retracted | WITHDRAWN names this exact revision |

- **`believed=False`:** the brief's flag [brief] means "no PROMOTED event names this revision". The API returns `status` plus a read-time `eligible`; a schema test forbids any believed, trusted or accepted column [poc].
- **Time axes:** valid_from/valid_to (the world; null means unknown), observed_at (the source's claim), captured_at (when the node obtained the bytes), recorded_at with record_pos (authority commit) [pp.86, 328]. Ordering uses record_pos only.

### L.6 Withdrawal and retrieval

- **Withdrawal:** the envelope {issuer, exact revision, reason, effective time, replacement, notification sequence} enters as an Episode. The adjudicator transaction verifies issuer authority, sets the fence to INVALIDATED and writes the INVALIDATES edge and WITHDRAWN event before any traversal [p.90].
- **Propagation:** a bounded breadth-first walk over essential edges appends STALE_MARKED and fences descendants. A truncated frontier becomes UNRESOLVED and guards deny. Affected, notified, acknowledged and unresolved counts are kept separately.
- **Stale is not false:** a REVALIDATE decision with new evidence clears it. No ledger posting moves; refunds are separate compensating postings [p.90].
- **Broker:** a DraftIntent citing a stale or retracted procedure_digest gets INDETERMINATE and stops [p.111].
- **Retrieval:** `mode=operational` (the default) returns promoted, unfenced, unexpired, in-scope State, stable Procedures, Invariants and Notes main, and never an unpromoted Episode. `mode=research` includes Episodes wrapped as data with source and status [p.85].
- **Read guarantee:** reads are exact-ID or `at_least=commit_token` and are never silently downgraded [p.88].

### L.7 SPINE-BOM manifest `spine.bom/1` [p.224]

```
{schema, tenant, bom_id, bom_revision, supersedes_manifest_digest,
 artifact:{kind: ANSWER|PROCEDURE, object_id, revision_id, digest},
 observer_policy_digest, evidence_graph_root, evidence_as_of_position, evidence_timestamp,
 limits:{max_depth, max_nodes, max_edges, cycle_rule:"REJECT"},
 dependencies:[{ordinal, ref:{issuer, revision_id, digest}, edge_type, materiality,
   rights:{grant_digest, license_digest, actions},
   royalty:{royalty_policy_digest, obligation_id|null}}],
 unknown_dependencies:[{hint_digest, reason}],
 revoked_dependencies:[{ref, withdrawal_digest}],
 completeness_label: COMPLETE_FOR_DECLARED_CLOSURE|TRUNCATED|MISSING_WITNESS|UNKNOWN_SOURCE}
```

The manifest is signed by the publisher's hot key. Under the strict profile, only COMPLETE_FOR_DECLARED_CLOSURE with no revoked dependency reaches Procedures stable [p.224].

### L.8 Binding the BOM into the fee split

| Rule | Mechanism |
|---|---|
| Three-way bind [p.416] | `royalty_policy` pins `bom_manifest_digest`; the consented quote pins `royalty_policy_digest` and `license_digest` [p.101]; the ledger `utilization_event` carries quote, acceptance, grant, BOM and policy digests, all inside the journal_tx request digest |
| An edge alone pays nothing [RGT-008, p.108] | the allocator reads only `royalty_policy.obligations[]`, never `provenance_edge` or `bom_dependency`; with no accepted quote and admitted utilization event (training DENY, routing, citation) there is no posting |
| No re-levy [BDR-006, p.175] | the 28% pool is computed once per UNIQUE(tenant, utilization_event_id); dependencies only divide the pool by weights that must sum to 10,000 bp; `cascade: NONE`; BOM revision 2 has a new digest, so it needs a new policy and a new accepted quote; a replay with a different BOM digest returns 409 |
| Conservation [p.127] | largest-remainder integers: 10,000,000 = 7,000,000 + (1,680,000 + 1,120,000) + 200,000; an unresolved beneficiary goes to named suspense |

### L.9 Active-state bundle, memory section [p.370]

- **`archive_manifest`:** {tenant, declared scope, snapshot_watermark, chain_head, checkpoint_digest, writer_fence, items:[{kind, id, digest, length, status_at_snapshot}] sorted, items_root, excluded:[{reason, count}], completeness}, signed by the exporting node.
- **Items:** revisions with their original signed envelopes, heads, signed decisions, edges, events 1..watermark, fences, BOM manifests, operation keys with request digests and stored results, the latest checkpoint, withdrawal cursors. Signing keys are never exported.
- **Import (nomad):** verify the manifest signature, then each item digest, then replay the hash chain to chain_head, then check that the checkpoint covers the watermark and that decision signatures match the exporter's key history. Install in one transaction as READ_ONLY until the cold-root rebinding grants the exclusive writer fence [CLI-018 to CLI-020]. Any mismatch names the item and aborts.

### L.10 Local Agent API surface

Paths are proposals; the prefix belongs to the Local Agent API appendix [poc].

| Call | Effect |
|---|---|
| POST `/spine/episodes` | ingress append; 201 {revision_id, commit_token, status: captured} |
| POST `/spine/promotion-proposals`, GET `/spine/promotion-proposals/{id}` | proposal Episode; 202; then PENDING, AWAITING_OWNER, COMMITTED, REJECTED or CONFLICT |
| GET `/spine/revisions/{id}`, `/spine/objects/{id}/head`, `/spine/lineage/{id}?depth=` | authoritative reads with derived status and all time axes |
| GET `/spine/query?mode=&class=&at_least=` | retrieval per L.6 |
| POST `/spine/bom-drafts`, GET `/spine/bom/{digest}` | unsigned BOM draft from a publisher app; the node validates and signs |
| GET `/spine/events?after=` | cursor feed |
| POST `/bundles/export`, `/bundles/import` | bundle with archive_manifest |

Apps cannot reach promotion commit, withdrawal apply, Invariants activation or checkpoint signing. On the mesh side, `POST /spine/v1/episodes` sits at the border and `/spine/v1/promotions` is on the node's internal listener only [p.101].

### L.11 Invariants to test

1. Ingress and app credentials cannot change head, decision, fence, Procedures or Invariants; injected listing text yields zero head updates [p.347].
2. Immutable tables reject UPDATE and DELETE; no belief column exists; API status equals the recomputed fold.
3. 100 identical operation keys give one effect; a changed body conflicts; two promotions on one head give exactly one commit [p.347].
4. A withdrawal committed first denies the racing promotion.
5. Positions are contiguous from 1; any tampered row breaks the chain; the checkpoint covers the chain head.
6. A Procedures promotion with a missing or mismatched cold-root approval is refused by the signer and writes zero rows.
7. Default retrieval never returns an unpromoted Episode.
8. Withdrawing an upstream dependency makes Alex's module Procedure stale and stops instant checkout; no posting moves.
9. Edge-only gives zero royalty postings; BOM growth on one utilization event leaves the upstream total at 2,800,000; the split sums to the fee; weights not summing to 10,000 bp give INFEASIBLE.
10. A TRUNCATED or UNKNOWN_SOURCE BOM blocks stable release.
11. Bundle: one flipped byte or missing item is named and aborts import; a retried original operation on nomad returns the recorded result.
12. Foreign-tenant IDs are rejected.

OPEN RISKS
- SQLite has no roles: principal separation inside the node rests on the authorizer allow-list and review, and the adjudicator signature is the only cryptographic backstop.
- The fixed container list has no adjudicator container, so `adjudicator.sock` is a second key slot in `<p>-signer`; compromising that container exposes both keys.
- The evaluator and canary are deterministic fixture replays by the same node, not independent review.
- A BOM declares its dependencies but cannot prove there is no undeclared source [p.224]; the 2% commons-reserve leg departs from the spec default (audit or clearing) and needs its own accepted tariff [p.135].
- Cross-appendix seams must match this appendix exactly: the API prefix, the signer socket protocol, and the ledger's `utilization_event` and `royalty_policy` schemas.

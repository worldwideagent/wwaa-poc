## Reference C3 - Interfaces between planes and between services

- Tags: [spec p.N], [brief], [poc]. "First" = first milestone gate needing the row.
- Signers: D hot delegate, A adjudicator, C cold root, V validators, Q = unsigned, proven by Merkle inclusion under a 2-of-3 checkpoint (sequencer and watchtower hold no keys).
- `wwap.envelope/1 = {v, type, payload, att[{ctx, key_id, sig}]}`; `sig = sign_with_ctx_str(JCS(ctx), "wwaa-poc/v1")`; ctx = 14 fields [spec p.443].

### 1. Local Agent API: `http://<p>-node:7100/agent/v1`, app interface only

Per-app bearer token; capabilities `read, draft, ingest, handler, sealed.open`; POSTs carry `Idempotency-Key` [spec p.87]; errors problem+json [spec p.470].

| Method, path | Cap | Request | Response | First | Src |
|---|---|---|---|---|---|
| GET `/meta` | any | - | openapi_digest, action_kinds[], capabilities[] | M1 | [poc] |
| GET `/principal` | read | - | account_id, policy_epoch, watermark, mandates[], budget breakdown | M1 | [spec p.367] |
| GET `/balances`, `/holds` | read | - | {kind, booked, ref_epoch, live}; {hold_id, term_cid, amount, state} | M1 | [poc] |
| POST `/mandate-requests` | draft | {actions[], purposes[], data_scope[], limits, expires_at} | approval{approval_request_digest, url} | M1 | [poc] |
| POST `/app-schemas` | draft | JSON Schema | app_schema_cid | M1 | [poc] |
| POST `/terms-drafts` | draft | protocol_terms, app_terms{app_schema_cid, body} | term_cid, all_in_total | M1 | [spec p.369] |
| POST `/drafts` | draft | DraftIntent (nine fields; node overwrites `source_manifest_digest`); `proposed_params = {term_cid, in_reply_to, app_terms}` | 200/202 {operation_id, decision, sub_state, reason_codes[], stage, action_intent_digest, approval, signer_invoked} | M1 | [spec p.555] |
| GET `/operations/{id}`; POST `.../reconcile` | read; draft | - | operation, receipts[]; reconcile never re-dispatches | M1 | [spec p.431] |
| GET `/events` | read; handler for `request.*` | cursor, wait, kinds | events[], next_cursor | M1 | [poc] |
| POST `/sealed`; POST `/sealed/{id}/open` | draft; sealed.open | recipient_authority_id, term_cid, in_reply_to, plaintext | operation; plaintext, `no-store` | M1 | [brief] |
| GET `/spine/query`, `/spine/revisions/{id}` | read | mode, class, at_least | revisions, derived status, time axes | M1 | [spec p.85] |
| POST `/spine/episodes` | ingest | opaque payload, app_schema_cid | 201 {revision_id, status: captured} | M2 | [spec p.101] |
| POST, GET `/spine/promotion-proposals` | draft; read | source_revision_id, target_object, expected_head | PENDING, NEEDS_APPROVAL, COMMITTED, REJECTED, CONFLICT | M2 | [spec p.87] |
| POST `/spine/bom-drafts`; GET `/spine/boms/{bom_revision_digest}` | draft; read | unsigned `spine.bom/1` | bom_revision_digest; manifest, completeness_label, royalty_policy_digest | M2 | [spec p.224] |
| POST `/bundles/export-requests`, `/bundles/import-requests`; GET `/bundles/{id}` | draft; read | target key ids; opaque bundle bytes | NEEDS_APPROVAL; bundle_id; state, import_report{verify2_equal} | M3 | [spec p.370] |

- `decision` ALLOW, DENY, INDETERMINATE; `sub_state` NEEDS_APPROVAL, PENDING, STALE. Evaluated drafts never return HTTP errors; a schema-failing draft is a recorded DENY `UNTYPED_PROPOSAL`; unparseable 400; key reuse with another body 409. [poc]
- `suggested_action` is a closed generic enum (GAPS), narrowed only by namespaced `purpose` and `data_scope` labels. [poc]
- `protocol_terms`, closed [spec p.369]: price, fees[], holds[{hold_id, amount, release_rule_digest, max_hold_epochs}], predicate and dispute digests, rights_dependencies[], observation_slots[], bond_ref. A waived hold is another `term_cid` with one hold line fewer. `app_terms.body` is hashed, never read.
- Not exposed: signing, keys, mandate issue, epoch bump, promotion commit, approval completion, ledger writes, raw envelopes. [spec p.366]

### 2. Event feed

Common: `{seq, event_id, kind, operation_id, episode_id, verification, deadline}`. Apps answer `request.*` with `POST /drafts` and `in_reply_to`; a missed deadline never auto-accepts.

| Kinds | Cap | Src |
|---|---|---|
| `request.quote`, `request.sealed_delivery`, `request.observation`, `request.evaluation` | handler | [poc] |
| `notice.acceptance`, `notice.dispute`, `operation.updated`, `approval.resolved` | read | [spec p.431] |
| `hold.updated`, `receipt.final`, `sealed.received` (id only) | read | [spec p.463] |
| `episode.captured`, `spine.status_changed` | read | [spec p.87] |
| `policy.epoch_changed`, `writer.fenced`, `bundle.updated` | read | [spec p.370] |

### 3. WWAP border: mesh, port 7000

Routes [spec p.101]: GET `/wwap/manifest`; POST `/wwap/v1/route/interest`, `/quotes`, `/consultations`; GET `/wwap/v1/operations/{id}`, `/notifications`; POST `/spine/v1/episodes` (other envelopes). Epoch and keyset come from checkpoint-attested policy state; a stale watermark gives INDETERMINATE.

| Type | Profile | Signer | Ledger effect | Src |
|---|---|---|---|---|
| `route.manifest`, `route.advert`, `route.interest` | route | D | none | [spec p.101] |
| `commerce.quote_request`, `.quote`, `.acceptance`, `.order_ack`; `op.status` | commerce | D | none | [spec p.496] |
| `vouch.hold_request` | commerce | D of payer | HOLD_OPEN | [spec p.275] |
| `vouch.instruction` | commerce | D of the party the terms name | HOLD_SETTLE, HOLD_RELEASE, HOLD_REFUND_BREACH | [spec p.275] |
| `vouch.hold_ack`, `vouch.receipt`, `vouch.allocation`, `auth.status` | commerce | Q | none | [spec p.463] |
| `access.release`, `access.reseal_request` | commerce | D of sender | none; released only after the hold is final | [brief] |
| `obs.statement` {observation_slot, measurements_digest} | commerce | D, co-signed | none; feeds completion and bond evidence | [spec p.497] |
| `completion.attestation`, `completion.decision` | commerce | D of the evaluator node, over an unsigned app result | permits HOLD_SETTLE or HOLD_RELEASE | [spec p.377] |
| `rights.terms`, `rights.grant`, `spine.bom` | rights | D of publisher | none | [spec p.510] |
| `rights.utilization_event`; `rights.use_receipt` | rights | D; Q | fee legs of HOLD_SETTLE, once per event | [spec p.524] |
| `dispute.case_intent`, `dispute.evidence` | dispute | D | none | [spec p.559] |
| `dispute.provisional_hold` | dispute | D, ledger ack Q | HOLD_FREEZE | [spec p.378] |
| `dispute.disposition` | dispute | D requests; validators apply pinned policy | HOLD_DISPOSE | [spec p.380] |
| `bond.evidence`: two statements at one (key, term_cid, observation_slot) | dispute | none | DECISION_RECORD, BOND_FREEZE; BOND_SLASH in a later block | [spec p.104] |
| `auth.mandate`; `auth.policy_update`; `bundle.manifest` | client | C; C; D of exporter | none; POLICY_UPDATE; none | [spec p.555] |
| `ledger.checkpoint` | - | V, two of three | finality | [spec p.464] |

### 4. Ledger service: sequencer mesh 7200, validators mesh 7300

| Method, path | Behaviour | Src |
|---|---|---|
| POST `/ledger/v1/ops` | from nodes and watchtower; one envelope plus `await_finality`; replay returns stored result, changed body 409 | [spec p.126] |
| POST `/ledger/v1/policy-updates` | from owner console; compare-and-swap on (account, expected epoch) | [spec p.447] |
| GET `/wwap/v1/operations/{id}` | original operation status | [spec p.101] |
| GET `/ledger/v1/status/{account_id}` | attested policy_epoch, keyset, checkpoint sequence | [spec p.576] |
| GET `/ledger/v1/checkpoints/{seq}`, `/proofs/{leaf_digest}`, `/accounts/{id}`, `/holds/{id}`, `/stream` | block, inclusion proof, {booked, ref}, ordered events | [spec p.464] |
| POST `/validator/v1/proposals`, `/finals` | from sequencer; signature only after a durable sequence-to-digest record | [poc] |

Decaying `{booked, ref}`: spendable, hold, lien, bond_free, bond_frozen. Exempt: `commons:collector`, `commons:reserve`, issuer. D = decay, F = commons fee line, C0 = carry.

| op_kind | Postings | Guard | Src |
|---|---|---|---|
| ISSUE_FIXTURE | issuer to spendable | genesis only | [poc] |
| BOND_POST, BOND_RELEASE | spendable to bond_free, back | no open lien or case | [brief] |
| HOLD_OPEN | payer to hold: P + C0 per hold line; obligor bond_free to lien | dispatch after ALLOW; term_cid | [brief] |
| HOLD_SETTLE (may be partial) | hold to collector: D; payees: P - F, fee lines split by royalty policy (largest remainder); reserve: F - min(F, D); payer: C0 - D + min(F, D); lien to collector, bond_free | pinned authority; one allocation per utilization event, bound to use receipt, bom_revision_digest, royalty_policy_digest | [spec p.416] |
| HOLD_RELEASE | hold to collector: D; payer: live; lien as above | never on timeout or UNKNOWN | [spec p.38] |
| HOLD_REFUND_BREACH | as release, plus lien to payer: D | signed breach | [brief] |
| HOLD_FREEZE | none; flags slice S | provisional hold | [spec p.378] |
| HOLD_DISPOSE | slice to collector, payee, payer; awards total S | pinned dispute policy | [spec p.380] |
| DEMURRAGE_SWEEP | account to collector: D | holds and liens only inside their own payout or terminal op | [brief] |
| BOND_FREEZE | bond_free to bond_frozen, capped at free cover | block carrying DECISION_RECORD | [spec p.163] |
| BOND_SLASH, BOND_UNFREEZE | bond_frozen to claimant, or bond_free | later block | [spec p.163] |
| CLOCK_ADVANCE, POLICY_UPDATE, DECISION_RECORD | none | forward only; compare-and-swap; digests only | [poc] |

### 5. Signer and cold-device sockets

`/run/wwaa/<name>.sock`; 4-byte length plus JCS, 256 KiB cap; peer uid checked. Request `{v, req_id, type, m, evidence}`; response `{req_id, result, code, key_id, signature, audit_seq}`, result SIGNED, REFUSED or INDETERMINATE. `m` is canonical signed-context bytes with an allow-listed purpose; no raw-bytes call. [poc]

| Socket | Operations | Src |
|---|---|---|
| `delegate.sock` | SIGN_DISPATCH (re-checks mandate chain, caps, fence), SIGN_ENVELOPE (refuses a second body at one observation coordinate), SIGN_CHILD_MANDATE, PREPARE_ROTATION, APPLY_POLICY_UPDATE | [spec p.366] |
| `adjudicator.sock` | SIGN_SPINE_DECISION (Procedures needs a matching cold-root approval) | [spec p.87] |
| `kem.sock` | KEM_DECAPSULATE (returns shared secret; KDF, AEAD in node) | [brief] |
| all three | GET_PUBLIC, GET_STATS | [poc] |
| `cold.sock` (cold-device; owner console only) | SIGN_ROOT_MANDATE, SIGN_POLICY_UPDATE, SIGN_APPROVAL, SIGN_PROMOTION_APPROVAL, GET_PUBLIC, GET_STATS; keyed by account_id | [spec p.576] |
| `verify2.sock` (nomad-verify2; nomad-node only; M3) | VERIFY_BUNDLE gives an ImportReport; import refused unless byte-identical to the node report | [poc] |

### 6. Owner-console approval kinds

`owner.localhost:8090/approve/{approval_request_digest}`; `approval_request = {kind, subject_digest, account_id, node_id, expires_at}`; card built from validated bytes [spec p.368]. Node side, mesh: GET `/owner/v1/approval-requests/{digest}`, POST `/owner/v1/approvals` [poc].

| Kind | Cold-device op | Cold-root signatures in the narrative | Src |
|---|---|---|---|
| MANDATE_ISSUE | SIGN_ROOT_MANDATE | mandates M1 (Act 1) and M2 (Act 2) on stage; M3 in Act 3 setup, off stage | [spec p.555] |
| PROMOTION_APPROVAL | SIGN_PROMOTION_APPROVAL | Act 2, one | [spec p.87] |
| CLIENT_REBIND | SIGN_POLICY_UPDATE | Act 3, one | [spec p.370] |
| EPOCH_BUMP | SIGN_POLICY_UPDATE | Act 4, one | [spec p.447] |
| ACTION_APPROVAL (exact action_intent) | SIGN_APPROVAL | none | [spec p.367] |

### 7. Inspector: GET only, reading node `/inspect/v1/*` and ledger GETs

| Path | Shows | Src |
|---|---|---|
| `/ledger/accounts`, `/ledger/journal` | T-accounts, sum-zero badge | [brief] |
| `/blocks/{seq}`, `/blocks/{seq}/verify` | checkpoint, signature sizes, server-side re-verify | [brief] |
| `/flow/{node}`, `/spine/{node}` | draft, decision, signer invoked or not; Episodes against State, BOM revisions | [brief] |
| `/royalty/{utilization_event_id}` | split drawn from postings | [brief] |
| `/effects`, `/imports/{bundle_id}`, `/hooks` | effects snapshot; both import reports; hook log | [poc] |

### 8. Demo-only hooks

Gates, all required: listener exists only with `WWAA_DEMO_HOOKS=1` (harness compose file only); bound to the internal `hooks` network (scenario-runner, sequencer, nodes); runner-held bearer token; every call logged and shown in the inspector.

| Hook | Where | Call | Src |
|---|---|---|---|
| Logical clock | sequencer | POST `/demo/v1/clock/advance` {hours}; a CLOCK_ADVANCE journal transaction | [brief] |
| `drop_ack_once`, `pause_status_follower` | node | POST `/demo/v1/faults` | [poc] |
| Leaked-key fixture | redteam-actor | own key, enrolled as a second delegate by bootstrap under the redteam profile | [poc] |
| Stop first client | host | make target; no container mounts the Docker socket | [poc] |
| Control page, 8084 | scenario-runner | POST `/v1/drills/exit`, `/v1/redteam/rt{n}`, `/v1/clock/advance`, `/v1/faults`; Origin and CSRF | [poc] |

### SUPERSEDED FORMS
- A: webhooks, `PUT /handlers`, port 7400, `/approve/{action_intent_digest}`, KEM in node.
- B: tag-prefixed signing with empty context; `holds{payment, deposit, waiver}`; ledger-signed and adjudicator-signed records.
- C: exempt holds, payer-funded `carry_lien`, separate RIGHTS_FEE_SPLIT.
- D: `KEM_UNSEAL`, `SIGN_PROMOTION`, sequencer and watchtower keys, single ceremony, cold process inside the console.
- J, G, K: guest-node, host-node, PUBLISH_LISTING, CHECKOUT_ATTEST; inspector drill POSTs.

### CHOICES MADE
- Terms authoring is `/terms-drafts`; Review S named no route.
- One feed; Appendix L `/spine/events` lost.
- `handler` gates `request.*` events; Appendix A registration lost.
- Sealing keeps `/sealed`; Review S `seal()` and `digest()` helpers lost.
- Provisional hold is a zero-posting flag (Appendix V); Audit K1 re-tranche lost.
- Validators decide dispositions under the pinned policy; Appendix B adjudicator form lost.
- M3 includes DISPUTE_SUBMIT and is signed off stage, keeping five on-stage cold-root signatures (Appendix N); Appendix J exact approval lost.
- Hooks on their own network (Audit K3); leak is the actor key (Appendix K); Appendix D key copy lost.

### GAPS
- Action enum beyond the brief. Default: DISCOVER, QUOTE_ACCEPT, PAY_HOLD, CONSULT_EXECUTE, DISPUTE_SUBMIT, AI_TRAINING, REDISTRIBUTE [brief] plus OBSERVE, OFFER_PUBLISH, QUOTE_ISSUE, SEALED_DELIVER, COMPLETION_CLAIM, RESULT_SUBMIT, HOLD_INSTRUCT [poc].
- `/mandate-requests`, `/app-schemas` and the owner, inspect, ledger, validator, verify2 and hook routes appear in no appendix; freeze the paths above in Wave 0.
- Public-key hand-off from network-less holders to bootstrap. Default: each holder writes a public record to a public-only volume.
- Hook port and control-to-redteam trigger. Default: 7900 on `hooks`; trigger over a harness network.
- Not seen: Audit K4, Reviews V1 to V5. Read in part: Appendices H, I, M, N, X; Audits K1, K3, K5; Review V6.

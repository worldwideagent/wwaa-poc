## Appendix A - Local Agent API v1 (the only bridge between apps and protocol)

**A.1 Conventions**
- Base `http://<p>-node:7400/agent/v1` on that principal's app network only; the WWAP border is a separate mesh listener [user][poc].
- Money: `{asset_id, exponent, amount:"<int>"}` [spec p.463]. Recipient, price, holds, fees and expiry are typed protocol fields; domain data rides only in opaque `app_terms` + `app_schema_cid`, hashed, never interpreted [user][poc].
- Auth: `Authorization: Bearer <token>`, one per app, file-mounted secret; the node stores its SHAKE256 digest and capability set [poc]. Capabilities: `read`, `draft`, `ingest`, `handler`, `sealed.open`. None exists for promotion commit, signing, ledger writes or key access [user].

**A.2 Endpoints** (every POST/PUT requires `Idempotency-Key`)

| Method, path | Purpose | Cap |
|---|---|---|
| GET `/meta` | version, OpenAPI digest, action kinds, caller capabilities | any |
| GET `/principal`, `/balances`, `/holds` | policy epoch, mandates, remaining budget (booked, held and UNKNOWN all count) [spec p.367], watermark | read |
| POST `/drafts` | submit DraftIntent | draft |
| GET `/operations/{id}` | stage, decision, receipts | read |
| POST `/operations/{id}/reconcile` | re-query effect owner under the original operation; never re-dispatches [spec p.431] | draft |
| GET `/events?cursor=` | durable-cursor feed [spec p.101] | read |
| GET `/spine/{class}`, `/spine/objects/{id}` | five classes [spec p.85]; `as_of_{valid,observed,recorded}` [spec p.86]; derived `status` | read |
| POST `/spine/episodes` | 201 `captured`; node assigns source labels [spec p.367] | ingest |
| POST `/spine/promotion-proposals` | proposal only; adjudicator commits by expected-head CAS [spec pp.87, 469] | draft |
| GET `/spine/boms/{bom_revision_cid}`, `/spine/boms?answer_digest=` | SPINE-BOM read | read |
| POST `/bundles/export-requests`, `/bundles/import-requests`; GET `/bundles/{id}` | active-state bundle, opaque bytes | draft; read |
| POST `/sealed` | seal a payload to a recipient; broker-checked disclosure | draft |
| POST `/sealed/{id}/open` | plaintext for the owner; `no-store`; logged as Episode | sealed.open |
| PUT `/handlers` | register callback URL and kinds | handler |

**A.3 Draft submission and operation status**

Body = DraftIntent [spec p.555] with `proposed_params = {term_cid, in_reply_to, app_schema_cid, app_terms}` [poc]. The node freezes `action_intent`; apps see only its digest. An evaluated draft is never an HTTP error [poc]; both non-ALLOW results stop the action [spec pp.110-111].

| decision | sub_state | HTTP | Meaning |
|---|---|---|---|
| ALLOW | DISPATCHED, CONFIRMED | 202, 200 | signed and enqueued once |
| INDETERMINATE | NEEDS_APPROVAL | 202 | `approval.url` = owner console `:8090/approve/{action_intent_digest}`; card built from validated action bytes [spec p.368]; approval binds identical bytes [spec p.367] |
| INDETERMINATE | PENDING | 202 | reservation not ready or effect UNKNOWN; preserved [spec p.555] |
| INDETERMINATE | STALE | 202 | status watermark or policy fence too old; fails closed [spec p.111] |
| DENY | none | 200 | bounded denial, no effect, zero signer calls [spec p.555] |

Reason codes, closed enum [poc]:
- DENY: `UNTYPED_PROPOSAL, ACTION_NOT_IN_MANDATE, RECIPIENT_NOT_ALLOWED, DATA_SCOPE_EXCEEDED, BUDGET_EXCEEDED, FEE_LIMIT_EXCEEDED, MANDATE_EXPIRED, POLICY_EPOCH_SUPERSEDED, TERM_CID_MISMATCH, UNKNOWN_CRITICAL_EXTENSION, RIGHTS_DENIED, DELEGATION_WIDENING, WRITER_FENCED`
- INDETERMINATE: `APPROVAL_REQUIRED, RESERVATION_PENDING, EFFECT_UNKNOWN, STATUS_WATERMARK_STALE, VERIFICATION_UNAVAILABLE`

Operation `stage`: DRAFT, ELIGIBLE, RESERVED, DISPATCHED, UNKNOWN, CONFIRMED, SETTLED [spec p.431], plus DENIED, EXPIRED [poc]; also `original_operation_id, action_intent_digest, term_cid, exposure, receipts[], next_poll_ms`. UNKNOWN keeps consuming budget and is never released on a local timeout [spec pp.38, 367]; only `reconcile` or an owner receipt moves it.

**A.4 SPINE-BOM read model** [user][spec p.224]

`bom_revision_cid, answer_digest, manifest_digest, observer_policy_digest, evidence_graph_root, evidence_timestamp, depth_limit, node_limit, edge_limit, unknown_dependencies[], revoked_dependencies[], completeness_label` (`COMPLETE_FOR_DECLARED_CLOSURE`, `TRUNCATED`, `MISSING_WITNESS`, `UNKNOWN_SOURCE`), `royalty_policy_digest, use_receipt_digests[]` [spec p.416]. Revisions are immutable; a BOM alone creates no royalty [spec p.108].

**A.5 Bundles and sealed delivery**
- Bundle requests always return NEEDS_APPROVAL (cold-root transfer decision); approval sets the snapshot watermark and exclusive writer fence; the importer stays read-only until catch-up; holds and idempotency keys survive [spec p.370].
- KEM, KDF and AEAD run in the node: apps pass plaintext in and get plaintext out, never keys [brief][poc].

**A.6 Handler webhooks (node to app)**
- Call: `POST {callback}/wwaa/handlers/{kind}` with a node token issued at registration; callback host must be the principal's own app [poc].
- Kinds: `quote_request, acceptance_notice, access_release_request, completion_evidence_request, dispute_notice, rights_use_request`.
- Body: `{handler_call_id, kind, operation_id, counterparty_authority_id, episode_id, verification, app_schema_cid, app_terms, deadline}` (already border-verified, stored as an Episode [brief]).
- Reply within 2 s: `{draft}`, `{decline_reason}`, or 202 then `POST /drafts` with `in_reply_to`. Replies pass the same broker; a timeout never auto-accepts [poc].

**A.7 Errors, idempotency, versioning**
- `application/problem+json`: `type, title, status, instance, code, operation_id, retryable, evidence_ref`; no stack traces or secrets [spec p.470].
- Codes: 400 `SCHEMA_INVALID`, 401 `TOKEN_INVALID`, 403 `CAPABILITY_MISSING`, 409 `IDEMPOTENCY_KEY_REUSED` or `REVISION_CONFLICT`, 413 `PROPOSAL_TOO_LARGE`, 422 `UNSUPPORTED_APP_SCHEMA`, 429 `QUOTA_LIMIT`, 503 `VERIFICATION_UNAVAILABLE`.
- Same key and request digest returns the same operation; same key with a different body is rejected [spec p.87].
- Additive-only within `/agent/v1`. Snapshot: `protocol/schemas/local_agent_api.v1.openapi.json`. `tests/boundary/test_openapi_drift.py` regenerates in-process and byte-compares; a second test asserts `wwaa_app_sdk` covers every `operationId` [user][poc].

**A.8 Deliberately not exposed**

Signing or signer-socket proxying; key or KEM material; mandate issuance or widening; policy-epoch bump; promotion commit; approval completion; ledger postings and checkpoints; raw WWAP envelopes; authoring of `action_intent` bytes; source or taint labels; hold release; slashing; other principals' data; admin or debug routes [user][spec p.366].

**OPEN RISKS**
- Bearer tokens have no channel binding (no mTLS); a compromised app can replay them within its capabilities.
- `sealed.open` necessarily hands plaintext to an untrusted app; the limitations document must say so.
- DENY as HTTP 200 departs from the spec's 403 mapping [spec p.470]; confirm before the snapshot freezes.
- Opaque `app_terms` could smuggle economics past the broker; needs a boundary test rejecting app schemas with money, recipient or expiry fields [spec p.369].
- Webhooks let an untrusted app stall the border; deadline and size caps must fit the 60-second demo budget.

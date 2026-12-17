# Audit K2 - Interface seam

Not visible at finish: Appendix P, Appendix X, Review T, Review U. Re-check K2-03 and K2-04 against Review U.

## 1. Contradictions

| ID | Where | Contradiction | Ruling | Change |
|---|---|---|---|---|
| K2-01 | A.7 / F.5 / H.3 / I | `local_agent_api.v1.openapi.json` vs `local-agent-api...`; `test_openapi_drift.py` vs `test_openapi.py`; flat `tests/boundary/` vs `static/`, `runtime/` | A's file name, I's directories, H's test name | F.5, A.7 |
| K2-02 | B.2 / C.4 / L | Tag `WWAA-POC/v1/<T>` vs `wwaa-poc/checkpoint/v1` vs `wwaa-poc/spine.x/1` | `wwaa-poc/<type>/<major>` + 0x00, one registry (brief R-008 needs only a NUL-ended prefix) | B.1, B.2, C.4 |
| K2-03 | B.1, D.3, M.2 / C.5, L.3, L.7, L.9, D.8, G.4 | Signature over JCS(ctx) vs over bare body or digest | B.1 for every key role; bodies enter only as `payload_digest` [spec p.443] | C.5, L, D.8, G.4 |
| K2-04 | A.5 / D.3 / M.1, S-10 | KEM in node (A); `KEM_UNSEAL` (D); decapsulate-only (M, S) | R6: `kem.sock` op `KEM_DECAPSULATE` returns the shared secret; KDF, AEAD, encapsulation in node | A.5, D.3 |
| K2-05 | A.3, A.7 / D.4 / Q.3 / K.0, K.2 | Refusal is 200 plus decision, or problem+json; bad draft is 400, 422 or DENY; key reuse is DENY or 409 | Local Agent API: evaluated draft 200/202 plus decision; schema-failing draft is a recorded DENY `UNTYPED_PROPOSAL` [brief R-086]; unparseable 400; key reuse 409. Problem+json refusals only at the mesh border [spec p.470] | Q.3 P4, K.0, K.2, D.4 |
| K2-06 | A.3 / D.7 / K.1 / Q.3 / L.4 | Rival spellings, e.g. `ACTION_NOT_IN_MANDATE` vs `MANDATE_ACTION_NOT_ALLOWED`; `POLICY_EPOCH_SUPERSEDED` vs `_STALE` | A.3 spellings; spec codes win where they exist (`GRANT_RESTRICTED`, `REVISION_CONFLICT`); enum below | D.7, K, Q.3, L.4, A.3 |
| K2-07 | A.3 / G.2 / L.10 / J | NEEDS_APPROVAL as a fourth decision; `AWAITING_OWNER`; `APPROVAL_REQUIRED` as a state | Three decisions [brief R-019]; `sub_state` NEEDS_APPROVAL; reason `APPROVAL_REQUIRED` | G.2, L.10, J |
| K2-08 | R7 / A, D, F, J, K, M | `guest-node`, `host-node`, `guest-signer`, `guest-hot` | R7 names | all |
| K2-09 | R-033 / J, K.3 / S-15, F.6 | `PUBLISH_LISTING`, `CHECKOUT_ATTEST`, `CLEANING_SCHEDULE`, `TRANSFER` fail the vocabulary lint and exceed the brief's seven actions | Closed generic enum; narrowing by namespaced `purpose_rules`, `data_scope` [user 3] | J, K.3 |
| K2-10 | A.2, A.4 / L.7-L.10 / B.3 / J | `/spine/boms/{cid}` vs `/spine/bom/{digest}`; `/bundles/export-requests` vs `/export`; `bom_revision_cid` vs `_digest` vs `bom_manifest_digest`; `bundle.manifest` vs `archive_manifest` | A's paths plus L-only routes; `bom_revision_digest`; L.7 field shape; `bundle.manifest` embeds the `spine.archive_manifest` digest | A.2, A.4, L.8-L.10, J |
| K2-11 | A.3 / F.5 / S-04 | `app_schema_cid` beside `app_terms` vs `app_terms={app_schema_cid, body}`; A would reject money-like keys, F never reads keys | F.5 [user 3] | A.1, A.3 |
| K2-12 | A.6, J / S-11 | Content webhook with 2 s reply vs contentless poke and pull | Poke, then `GET /events` and `POST /drafts` with `in_reply_to` [user 3, 5] | A.6, J, I |
| K2-13 | A.3, G.4 / G.3, L.4, J | `/approve/{action_intent_digest}` cannot address promotion or rebind approvals | `/approve/{approval_request_digest}`; `approval_request{kind, subject_digest, account_id, node_id, expires_at}` | A.3, G.4 |
| K2-14 | B.3 / L.3 / K.5 / E-11 | `dispute.*` signed by "adjudicator"; finding issued by watchtower key or adjudicator | R3: the validator-signed block is the finding; "adjudicator" means the SPINE key only; `SIGN_PROMOTION` becomes `SIGN_SPINE_DECISION` | B.3, K.5, E-11, D.3 |
| K2-15 | C-2, R-017 / D.3, M.2 | One `signer.sock`, 0600, shared uid vs three sockets, 0660, distinct uids | D.3 [R6, user 3]; add a POC-DEC | checklist, E |
| K2-16 | F.5, F.7 / I / S-17 | Joint-owner `CODEOWNERS` vs `OWNERS.yaml`; hand-written vs generated SDK models; `VERSIONS.lock` sha256 | `OWNERS.yaml`, one owner per path [user 5]; generated models; SHAKE256 pins | F.5, F.7, I |
| K2-17 | R-032 / D.5 / B.3 | Mandate: brief's nine names vs spec's 19 plus `x_poc_attenuation` vs top-level `parent_mandate_digest` | D.5 (R5 needs `budget_authority_id`); brief names as a POC-DEC alias table | B.3, E |

## 2. Canonical registry

- **Local Agent API:** `http://<node>:7400/agent/v1`, app network only; the WWAP border is a second listener on mesh (port unassigned).
- **UI origins:** `inspector.localhost:8080`, `guest.localhost:8081`, `host.localhost:8082`, `nomad.localhost:8083`, `owner.localhost:8090`.
- **Snapshots:** `protocol/schemas/local_agent_api.v1.openapi.json`; `protocol/schemas/wire/<type>.schema.json`; `VERSIONS.lock`.
- **Capabilities:** `read`, `draft`, `ingest`, `handler`, `sealed.open`.
- **Decision:** `ALLOW | DENY | INDETERMINATE`; `sub_state` `NEEDS_APPROVAL | PENDING | STALE`.
- **DENY reasons:** `UNTYPED_PROPOSAL, ACTION_NOT_IN_MANDATE, RECIPIENT_NOT_ALLOWED, DATA_SCOPE_EXCEEDED, BUDGET_EXCEEDED, FEE_LIMIT_EXCEEDED, MANDATE_EXPIRED, POLICY_EPOCH_SUPERSEDED, KEY_NOT_IN_KEYSET, TERMS_NOT_PINNED, TERM_CID_MISMATCH, UNKNOWN_CRITICAL_EXTENSION, GRANT_RESTRICTED, DELEGATION_WIDENING, WRITER_FENCED`.
- **INDETERMINATE reasons:** `APPROVAL_REQUIRED, RESERVATION_PENDING, EFFECT_UNKNOWN, STATUS_WATERMARK_STALE, VERIFICATION_UNAVAILABLE, PROCEDURE_NOT_CURRENT`. `reason_codes[0]` is the first failure in D.4 order.
- **Border and ledger codes:** separate enum; K's spellings where A.3 has no equivalent.
- **Stages:** `DRAFT, ELIGIBLE, RESERVED, DISPATCHED, UNKNOWN, CONFIRMED, SETTLED, DENIED, EXPIRED`.
- **Envelope:** `wwap.envelope/1 = {v, type, payload, att[{ctx, alg, key_id, sig}]}`; types as B.3, plus `spine.decision`, `spine.promotion_approval`, `spine.bom`, `spine.checkpoint`, `spine.archive_manifest`, `ledger.checkpoint`, `approval_request`.
- **Digest:** `SHAKE256(tag(T) || JCS(o), 64)`; text `s512:<128 lower-case hex>`; fields end `_digest` except `term_cid`, `app_schema_cid`.
- **Signing input:** `Sign(sk, tag(sig) || JCS(ctx))`, 14-field ctx, pure mode, empty context string.
- **Key id (defined nowhere; proposed):** `D(key, {suite_id, public_key})`; fingerprints are display-only prefixes.
- **Identifiers:** owners `sam|alex|maya` in fixtures and deploy only, never protocol code; `account_id` = `stable_account_anchor` = L's `tenant`; nodes, signers, apps per R7; sockets `/run/wwaa/{delegate,adjudicator,kem}.sock`.

## 3. Wave 0 contract files (owner 0B unless stated; integrator after `w0-frozen`)

- `protocol/schemas/local_agent_api.v1.openapi.json`, plus snapshots for the mesh border, ledger, owner and inspect APIs.
- `protocol/schemas/wire/*.schema.json`.
- `protocol/wwaa_core/{dst,errors,canonical}.py`, `protocol/wwaa_core/types/`.
- `protocol/services/isolated_signer/protocol.py` (signer and cold-device request types).
- `protocol/wwaa_ledger/txtypes.py` (op and account kinds per R2).
- `protocol/services/agent_node/ports.py`.
- `sdk/wwaa_app_sdk/{models,api}.py` (generated) with the vendored snapshot.
- `deploy/services.manifest.yaml` (R7 names, ports, uids, networks, sockets).
- `OWNERS.yaml`, `VERSIONS.lock`.
- Golden vectors: I gives `tests/fixtures/` to 0A; carve out `tests/fixtures/contract/` for 0B.
- `.importlinter`, `BOUNDARIES.md`: unowned in I; assign 0A.

## 4. Assumed but defined nowhere

- Mesh border routes and port (J: `/wwap/v1/quotes`, `/consultations`, `/operations/{id}`; L: `/spine/v1/episodes`).
- Ledger API: hold submit, settle, provisional hold, evidence, `/ledger/v1/policy-updates` compare-and-swap, status watermark; sequencer-to-validator propose and vote.
- Owner API between node and console; cold-device request set (D.8 has three types, G five cards, L adds Invariants activation, J a rebinding decision).
- Inspector read API (K's `effects_snapshot`, signer `GET_STATS`); scenario-runner control API (`POST /v1/redteam/rtN`, clock advance, fault hooks).
- Terms authoring: who builds `Terms/1` and `term_cid` (S-04); `app_schema_cid` registration (F.5).
- Schemas for `royalty_policy`, `utilization_event`, `bond_terms`, predicate result (S-08), observation-slot coordinate (S-13, K.5), reseal request (J Act 3 step 8), `spine.withdrawal`.
- Operation status lacks `signer_calls` and lookup by `proposal_id` (Q, G.2); budget breakdown (S-17); duplicate-key-rejecting parser (Q).

## OPEN QUESTIONS

1. Mandate wire names: the spec's 19 (K2-17) or the brief's nine, which R1 read literally favours?
2. Which generic action kinds extend the brief's seven for provider-side drafts (offer publish, quote issue, access release, observe, completion claim, bundle export)?
3. Is poke-and-pull (K2-12) accepted? It removes the webhook contract and rewrites J's handler steps.
4. Who authorises `dispute.disposition` in Act 3: a pinned rule executed in a validator block, or a named decision authority with its own key?
5. Signer: may `KEM_DECAPSULATE` return the shared secret to the node (K2-04), and is 0660 with distinct uids an accepted departure from the brief's 0600 (K2-15)?

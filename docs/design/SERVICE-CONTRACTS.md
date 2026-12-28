# Internal Service Contracts Frozen by Package 0S

This document indexes the internal protocol-plane HTTP service contracts frozen outside the Local Agent API (`/agent/v1`). Each contract lives in Python under `protocol/wwaa_services/`, exports a byte-stable OpenAPI 3.1 snapshot under `protocol/schemas/openapi/`, validates frozen wire records through `wwaa_core.types.validate`, disables FastAPI documentation routes, answers HTTP 501 `application/problem+json` on unimplemented backend methods, and ships a blocking `httpx` client with injectable transport (`SyncASGITransport` for in-process multi-service execution).

Authority followed: `docs/design/PLAN.md` -> `docs/design/RULINGS.md` -> `docs/design/notes/reference-C3` (§3–§8), `reference-C1`, `reference-C2`, and `appendix-B/C/D`. Every snapshot is drift-checked by `make contracts-check` (`tools/gen_service_openapi.py --check`).

---

## 1. WWAP Border (`wwaa_services.agent_node.border_contract`)

- **Listener:** `<p>-node`, `mesh` network, port `7000` (never reachable from any `app-*` network; rule 9).
- **Snapshot:** `protocol/schemas/openapi/wwap_border.v1.openapi.json`
- **Factory / Client:** `create_border_router`, `create_border_app`, `BorderBackend`, `UnimplementedBorderBackend`, `BorderClient`.

| Method | Path | Network & Port | Caller | Body | Result | First Milestone |
|---|---|---|---|---|---|---|
| `GET` | `/healthz` | `mesh:7000` | Compose health probe, mesh peers | — | `BorderHealthResponse` (`status`, `node_id`, `account_id`, `policy_epoch`, `watermark`) | M1 |
| `GET` | `/wwap/manifest` | `mesh:7000` | Peer agent nodes | — | `BorderManifestResponse` (`node_id`, `account_id`, `policy_epoch`, `profiles`, key ids as untrusted hints) | M1 |
| `POST` | `/wwap/v1/route/interest` | `mesh:7000` | Peer agent nodes | One `wwap.envelope` (`route.interest` / `route.advert`) | `BorderEnvelopeResponse` (`accepted`, `operation_id`, `stage`, `decision`, `reason_codes`, optional `reply_envelope`) | M1 |
| `POST` | `/wwap/v1/quotes` | `mesh:7000` | Peer agent nodes | One `wwap.envelope` (commerce quote / acceptance / hold instruction / release) | `BorderEnvelopeResponse` | M1 |
| `POST` | `/wwap/v1/consultations` | `mesh:7000` | Peer agent nodes | One `wwap.envelope` (rights / consultation / completion / dispute) | `BorderEnvelopeResponse` | M2 |
| `POST` | `/spine/v1/episodes` | `mesh:7000` | Peer agent nodes | One `wwap.envelope` (captured as unpromoted SPINE Episode) | `BorderEnvelopeResponse` (`episode_digest`) | M1 |
| `GET` | `/wwap/v1/operations/{operation_id}` | `mesh:7000` | Peer agent nodes | — | `BorderOperationStatusResponse` (`stage`, `decision`, `reason_codes`, `receipts[]`, `retryable`) | M1 |
| `GET` | `/wwap/v1/notifications` | `mesh:7000` | Peer agent nodes | Query: `cursor`, `wait_ms`, `limit` | `BorderNotificationsResponse` (`notifications[]`, `next_cursor`, `has_more`) | M1 |

Every POST body is parsed with `wwaa_core.canonical.loads_strict` and validated with `wwaa_core.types.validate("wwap.envelope", ...)`. Unknown envelope `type` values are rejected with HTTP 400 `application/problem+json` (`code="UNTYPED_PROPOSAL"`, `reason_codes=["UNTYPED_PROPOSAL"]`), never HTTP 500.

---

## 2. Node Owner Approval Surface (`wwaa_services.agent_node.mesh_contract`)

- **Listener:** `<p>-node`, `mesh` network, port `7000` (separate from UI origin `owner.localhost:8088`).
- **Snapshot:** `protocol/schemas/openapi/owner.v1.openapi.json`
- **Factory / Client:** `create_owner_router`, `create_owner_app`, `OwnerBackend`, `UnimplementedOwnerBackend`, `OwnerClient`.

| Method | Path | Network & Port | Caller | Body | Result | First Milestone |
|---|---|---|---|---|---|---|
| `GET` | `/owner/v1/approval-requests` | `mesh:7000` | `owner-console` | Query: optional `status` (`PENDING\|APPROVED\|DENIED\|EXPIRED`) | `ApprovalRequestsListResponse` (`requests[]` of `ApprovalRequestSummary`: digest, kind, `account_id`, `status`) | M1 |
| `GET` | `/owner/v1/approval-requests/{approval_request_digest}` | `mesh:7000` | `owner-console` | — | `ApprovalRequestCardResponse` (`canonical_payload_b64`, `canonical_payload_digest`, typed `mandate_card` / `promotion_card` / `policy_card` / `action_card`, separated `untrusted_app_label`) | M1 |
| `POST` | `/owner/v1/approvals` | `mesh:7000` | `owner-console` | Header `Idempotency-Key`; `OwnerApprovalSubmission` (`outcome`, validated `signed_record` + `signature.block` when `APPROVED`) | `OwnerApprovalAck` (`accepted`, `status`, `verified_cold_root_key_id`, `reason_codes`) | M1 |
| `POST` | `/owner/v1/key-changes` | `mesh:7000` | `owner-console` | — | `ApprovalRequestSummary` of an `EPOCH_BUMP` request. The node's signer stages a new working key; nothing is in force before the owner's cold key has signed. An open request is returned again | M4 |

---

## 3. Node Read-Only Inspection Surface (`wwaa_services.agent_node.mesh_contract`)

- **Listener:** `<p>-node`, `mesh` network, port `7000`. Strictly `GET` only (enforced by test; rule 11).
- **Snapshot:** `protocol/schemas/openapi/inspect.v1.openapi.json`
- **Factory / Client:** `create_inspect_router`, `create_inspect_app`, `InspectBackend`, `UnimplementedInspectBackend`, `InspectClient`.

| Method | Path | Network & Port | Caller | Body / Query | Result | First Milestone |
|---|---|---|---|---|---|---|
| `GET` | `/inspect/v1/flow` | `mesh:7000` | `inspector` | Query: `limit` | `InspectFlowResponse` (`signer_accept_count`, `signer_refuse_count`, `entries[]` with decision, reasons, `signer_invoked`) | M1 |
| `GET` | `/inspect/v1/spine` | `mesh:7000` | `inspector` | Query: `spine_class`, `limit` | `InspectSpineResponse` (`revisions[]` with derived status, validated `spine.bom` `boms[]`) | M1 |
| `GET` | `/inspect/v1/effects` | `mesh:7000` | `inspector` | — | `InspectEffectsResponse` (validated `active_state.summary`, `writer_fence`, `active_mandate_digests`) | M1 |
| `GET` | `/inspect/v1/hooks` | `mesh:7000` | `inspector` | — | `InspectHooksResponse` (`hooks_enabled`, `events[]` demo-hook audit log) | M1 |
| `GET` | `/inspect/v1/imports/{bundle_id}` | `mesh:7000` | `inspector` | — | `InspectImportResponse` (`reports_equal`, `node_report`, `verify2_report`) | M3 |

`create_mesh_app(owner_backend, inspect_backend)` is also provided to mount `/owner/v1/*` and `/inspect/v1/*` together on a node's mesh listener alongside `create_border_router`.

---

## 4. Governed Demo Hooks (`wwaa_services.agent_node.hooks_contract`)

- **Listener:** `<p>-node` (faults) and `ledger-sequencer` (clock), `hooks` internal network, port `7900` (rule 14).
- **Env Gate:** Routes are mounted **only** when `WWAA_DEMO_HOOKS=1`; otherwise both apps mount zero routes (`live_route_table(app) == {}`) and return HTTP 404 `application/problem+json`.
- **Auth:** Runner-held bearer token (`Authorization: Bearer <hooks_token>`), distinct from app tokens.
- **Snapshots:** `protocol/schemas/openapi/hooks_node.v1.openapi.json` and `protocol/schemas/openapi/hooks_sequencer.v1.openapi.json`.
- **Factory / Client:** `create_node_hooks_router`, `create_node_hooks_app`, `NodeHooksClient`; `create_sequencer_hooks_router`, `create_sequencer_hooks_app`, `SequencerHooksClient`.

### 4a. Node Fault Hooks (`hooks_node.v1.openapi.json`)

| Method | Path | Network & Port | Caller | Body | Result | First Milestone |
|---|---|---|---|---|---|---|
| `POST` | `/demo/v1/faults` | `hooks:7900` | `scenario-runner` | Header `Idempotency-Key`; `NodeFaultRequest` (`fault: IdentStr`, known names `drop_ack_once \| pause_status_follower`, `active`, optional `reason`) | `NodeFaultResponse` (`recorded_seq`, `node_id`, `fault`, `active`, `recorded_epoch`); unknown fault name answers HTTP `404` `problem+json` (`code="NOT_FOUND"`, ruling 17) | M1 |
| `GET` | `/demo/v1/log` | `hooks:7900` | `scenario-runner` | — | `HooksLogResponse` (`service_id`, `entries[]`) | M1 |

### 4b. Sequencer Clock Hook (`hooks_sequencer.v1.openapi.json`)

| Method | Path | Network & Port | Caller | Body | Result | First Milestone |
|---|---|---|---|---|---|---|
| `POST` | `/demo/v1/clock/advance` | `hooks:7900` | `scenario-runner` | Header `Idempotency-Key`; `ClockAdvanceRequest` (`hours: int` in `1..8760`, strictly forward-only; floats/bools rejected) | `ClockAdvanceResponse` (`recorded_seq`, `previous_epoch`, `new_epoch`, `hours_advanced`, `tx_id`, `checkpoint_seq`) | M1 |
| `GET` | `/demo/v1/log` | `hooks:7900` | `scenario-runner` | — | `HooksLogResponse` (`service_id`, `entries[]`) | M1 |

---

## 5. Ledger Sequencer (`wwaa_services.ledger_node.contract`)

- **Listener:** `ledger-sequencer`, `mesh` network, port `7200`.
- **Snapshot:** `protocol/schemas/openapi/ledger_sequencer.v1.openapi.json`
- **Factory / Client:** `create_sequencer_router`, `create_sequencer_app`, `SequencerBackend`, `UnimplementedSequencerBackend`, `SequencerClient`.

| Method | Path | Network & Port | Caller | Body / Query | Result | First Milestone |
|---|---|---|---|---|---|---|
| `GET` | `/healthz` | `mesh:7200` | Compose probe, mesh services | — | `SequencerHealthResponse` (`current_epoch`, `latest_checkpoint_seq`, `validator_set_digest`, `threshold`) | M1 |
| `POST` | `/ledger/v1/ops` | `mesh:7200` | Agent nodes, `watchtower` | Header `Idempotency-Key`; `LedgerOpRequest` (`operation_id`, `wwap.envelope`, optional `evidence: list[LedgerEvidenceItem]`, `await_finality`, `wait_ms`) | `LedgerOpResponse` (`status: ACCEPTED\|FINAL\|REJECTED`, `reason_codes`, `tx_id`, `vouch.receipt`, `checkpoint_seq`, `inclusion_proof`, `replayed`) | M1 |
| `POST` | `/ledger/v1/policy-updates` | `mesh:7200` | `owner-console` | Header `Idempotency-Key`; `PolicyUpdateRequest` (`auth.policy_update` with its `new_keyset` & `new_keys`, or `client.rebind` without them, `signature.block`) | `PolicyUpdateResponse` (`status`, `policy_state`, `unresolved_effects_digest`, `checkpoint_seq`; CAS mismatch -> HTTP 409 `POLICY_EPOCH_CAS_CONFLICT`) | M3 (rebind), M4 (epoch bump) |
| `GET` | `/wwap/v1/operations/{operation_id}` | `mesh:7200` | Agent nodes | — | `LedgerOperationStatusResponse` (`status`, `stage`, `receipt`, `checkpoint_seq`, `inclusion_proof`) | M1 |
| `GET` | `/ledger/v1/status/{account_id}` | `mesh:7200` | Agent nodes, `owner-console` | — | `AccountStatusResponse` (`account.policy_state`, `keyset`, `keys`, `delegate_bindings`, `active_writer_fence`, `active_update` (the signed update that set the present epoch), `observed_epoch`, `max_status_age`, `checkpoint_seq`, `checkpoint_digest`, `execution_domain_digest`, `validator_set_digest`; `.to_account_state_snapshot()` & `.to_policy_watermark()`) | M1 |
| `GET` | `/ledger/v1/checkpoints/latest` | `mesh:7200` | Agent nodes, `inspector`, `watchtower` | — | `FinalizedCheckpointView` (matches `FinalizedCheckpoint.to_dict()`; `.to_finalized_checkpoint()`) | M1 |
| `GET` | `/ledger/v1/checkpoints/{seq}` | `mesh:7200` | Agent nodes, `inspector`, `watchtower` | — | `FinalizedCheckpointView` | M1 |
| `GET` | `/ledger/v1/proofs/{leaf_digest}` | `mesh:7200` | Agent nodes, `inspector` | — | `InclusionProofResponse` (`checkpoint_seq`, `history_root`, `MerkleProofView`) | M1 |
| `GET` | `/ledger/v1/accounts/{account_id}` | `mesh:7200` | Agent nodes, `inspector` | — | `LedgerAccountResponse` (`accounts[]` with `booked`, `ref_epoch`, `live`) | M1 |
| `GET` | `/ledger/v1/holds/{hold_id}` | `mesh:7200` | Agent nodes, `inspector` | — | `LedgerHoldResponse` (hold amounts, `booked`/`ref_epoch`/`live_amount`, `state`, `frozen_slices[]`, optional `bond_lien_released`) | M1 |
| `GET` | `/ledger/v1/journal` | `mesh:7200` | `inspector` | Query: `after_seq`, `limit`, `op` (`LedgerOp`) | `LedgerJournalPageResponse` (`entries[]` with validated `ledger.transaction`, `sum_zero_verified`) | M1 |
| `GET` | `/ledger/v1/stream` | `mesh:7200` | Agent nodes, `watchtower`, `inspector` | Query: `cursor`, `wait_ms`, `limit` | `LedgerStreamResponse` (`events[]`, `next_cursor`, `has_more`) | M1 |

---

## 6. Ledger Validators (`wwaa_services.ledger_node.contract`)

- **Listener:** `validator-1..3`, internal `ledger` network, port `7300` (reachable **only** by `ledger-sequencer`; never reachable from `mesh` or any agent node per RULINGS).
- **Snapshot:** `protocol/schemas/openapi/ledger_validator.v1.openapi.json`
- **Factory / Client:** `create_validator_router`, `create_validator_app`, `ValidatorBackend`, `UnimplementedValidatorBackend`, `ValidatorClient`.

| Method | Path | Network & Port | Caller | Body | Result | First Milestone |
|---|---|---|---|---|---|---|
| `GET` | `/healthz` | `ledger:7300` | Compose probe, `ledger-sequencer` | — | `ValidatorHealthResponse` (`validator_id`, `validator_key_id`, `head_sequence`, `head_digest`, `signing_profile`) | M1 |
| `POST` | `/validator/v1/proposals` | `ledger:7300` | `ledger-sequencer` | Header `Idempotency-Key`; `ValidatorProposalRequest` (`signing_profile`, `execution_domain_digest`, `ledger.checkpoint`, `body_digest`, `tx_root`, `compartment_manifest`, `envelopes[]`, `transactions[]`) | `ValidatorProposalResponse` (`accepted`, profile-validated `validator.signature` `vote`, or refusal `reason_codes[]`) | M1 |
| `POST` | `/validator/v1/finals` | `ledger:7300` | `ledger-sequencer` | Header `Idempotency-Key`; `ValidatorFinalRequest` (`FinalizedCheckpointView`) | `ValidatorFinalResponse` (`applied`, `head_sequence`, `reason_codes[]`) | M1 |

---

## 7. Open Questions Decided in This Freeze

1. **Snapshot split for multi-surface services.** Rather than one monolithic snapshot for an agent node or the hooks listener, each distinct listener/security boundary gets its own OpenAPI snapshot (`wwap_border`, `owner`, `inspect`, `hooks_node`, `hooks_sequencer`, `ledger_sequencer`, `ledger_validator`). This lets every live FastAPI app satisfy rule 12 ("live route table equals its committed snapshot") directly and isolates the strictly `GET`-only `/inspect/v1/*` contract from `/owner/v1/*`.
2. **Supporting both `production-128s` and `test-128f` validator votes.** The frozen `wwaa_core.types.ledger.ValidatorSignature` hardcodes `slh-dsa-shake-128s` (noted in `wwaa_ledger.quorum` as CR-CHAIN-01). `FinalizedCheckpointView` and `ValidatorProposalResponse` therefore validate votes via `wwaa_ledger.quorum.validate_validator_vote_shape(vote, signing_profile=...)`, keeping `production-128s` strictly on `128s` while permitting labelled `test-128f` chains in fast-tier tests (PLAN ruling 9).
3. **Complete gate snapshot in `GET /ledger/v1/status/{account_id}`.** Reference C3 §4 listed only policy epoch, keyset and checkpoint sequence, whereas `wwaa_core.mandates.models.AccountStateSnapshot`, `PolicyWatermark` and `wwaa_core.broker.gate.GateSnapshot` also require the enrolled `keys` map, `delegate_bindings`, `active_writer_fence`, `observed_epoch`, `max_status_age`, `execution_domain_digest` and `validator_set_digest`. All of these are included on `AccountStatusResponse` with `.to_account_state_snapshot()` and `.to_policy_watermark()` helpers.
4. **Hooks listener separation and zero-route off state.** Node faults (`/demo/v1/faults`) and the sequencer clock hook (`/demo/v1/clock/advance`) share port `7900` on the `hooks` network and both carry `GET /demo/v1/log` plus runner bearer-token auth, but live on separate apps (`create_node_hooks_app`, `create_sequencer_hooks_app`). When `WWAA_DEMO_HOOKS != "1"`, neither app mounts any router at all (`live_route_table(app) == {}`) and every request gets HTTP 404 `application/problem+json`.
5. **Requiring `Idempotency-Key` on service POST mutations.** `POST /owner/v1/approvals`, `POST /demo/v1/faults`, `POST /demo/v1/clock/advance`, `POST /ledger/v1/ops`, `POST /ledger/v1/policy-updates`, `POST /validator/v1/proposals`, and `POST /validator/v1/finals` all require header `Idempotency-Key`. Border envelope POSTs (`/wwap/v1/*`, `/spine/v1/episodes`) carry their replay key inside the signed envelope's `signed.context.operation_id` and therefore take raw `wwap.envelope` bodies without an extra header.
6. **Blocking client in-process ASGI transport.** FastAPI apps are ASGI while `httpx.Client` is blocking. Both `border_contract` and `ledger_node.contract` provide `SyncASGITransport` (wrapping `httpx.ASGITransport` with thread-safe fallback when called from inside an already-running event loop), enabling two FastAPI services to call each other in one process with zero network and zero `starlette.testclient` deprecation warnings.
7. **Package independence.** `wwaa_services.ledger_node.contract` imports only `wwaa_core` and `wwaa_ledger` (never `wwaa_services.agent_node`), keeping the ledger service cleanly decoupled from the agent node.

---

## 8. Items in Reference C3 Not Expressed Here

- **Inspector UI web pages (`inspector:8080`) and Owner Console web pages (`owner-console:8088`).** C3 §6–§7 list browser HTML routes (`/approve/{digest}`, `/ledger/accounts`, `/blocks/{seq}/verify`, `/royalty/{utilization_event_id}`, etc.). Those are server-rendered HTML UI routes owned by the `inspector` and `owner-console` packages, not JSON service APIs.
- **Demo Control UI & red-team trigger (`scenario-runner:8084`, `redteam-actor:7700`).** C3 §8 lists harness UI POSTs (`/v1/drills/exit`, `/v1/redteam/rt{n}`, etc.), which live in `scenarios/control/` (harness plane) rather than `protocol/wwaa_services/`.
- **Unix domain socket protocols (`delegate.sock`, `adjudicator.sock`, `kem.sock`, `cold.sock`, `verify2.sock`).** C3 §5 socket framing is already frozen in `wwaa_services.isolated_signer.protocol`, `wwaa_services.cold_device.protocol`, and the `verify2` package; HTTP OpenAPI snapshots do not apply to Unix sockets.
- **Per-envelope-type border payload allowlists.** C3 §3 lists envelope types (such as `commerce.quote_request`, `commerce.order_ack`, `vouch.hold_request`, `vouch.hold_ack`, `vouch.allocation`, `auth.status`, `access.reseal_request`, `completion.decision`, `rights.terms`, `rights.grant`, `rights.utilization_event`, `dispute.evidence`, `dispute.provisional_hold`, `bond.evidence`, `op.status`) that do not exist as separate `wwaa_core.dst.RECORD_TYPES` entries in frozen package 0B. The border contract validates against `wwaa_core.dst.RECORD_TYPES` (via `wwaa_core.types.validate("wwap.envelope", ...)`), and routing a specific record type to a specific border path is enforced by the node implementation (not hard-coded per path in the schema) so additive record-type updates stay backwards-compatible.
- **Exact `app_terms` / `payload` JSON Schema inside OpenAPI.** Because `wwaa_core.types.validate` is the Python authority (including the RFC 8785 float ban and cross-field checks), embedded frozen wire records appear in the OpenAPI snapshots as documented `type: object` schemas while full structural enforcement happens at runtime through `wwaa_core.types.validate` and `loads_strict`.

---

## 9. Additions in round 4

All round 4 contract updates are strictly **additive** (no existing route, model field, method name, or `Protocol` signature changed or was removed; new fields are optional with defaults; new backend methods return HTTP 501 `application/problem+json` on `Unimplemented*Backend`).

### 9a. Local Agent API (`wwaa_services.agent_node.api_contract`, snapshot `local_agent_api.v1.openapi.json`)

- **Strict raw-bytes JSON parsing on every `POST` route (`_StrictJsonAPIRoute`, `parse_strict_api_json`).** Before FastAPI/Pydantic parses or validates any `POST` body (and before any backend method is called), raw request bytes are parsed with `wwaa_core.canonical.loads_strict` plus a `-0` token check. Duplicate keys, floats, `-0`, exponents, leading zeros, `NaN`/`Infinity`, or out-of-range integers are refused with HTTP `400` `application/problem+json`, `code="SCHEMA_INVALID"`, and `reason_codes=["UNTYPED_PROPOSAL"]`. `ProblemDetail` gained optional `reason_codes: list[ReasonCode] = []`.
- **New `GET` routes (capability `read`):**
  - `GET /agent/v1/royalty-policies/{royalty_policy_digest}` (`operationId=get_royalty_policy`) -> `RoyaltyPolicyResponse` (`royalty_policy_digest`, `bom_revision_digest`, `license_digest`, `asset_id`, `exponent`, `fee_split[]` & `pool_split[]` of `RoyaltySplitWeight` with `payee_account_id` and `basis_points` integer strings, `pool_account_id`, `cascade="NONE"`). Backend: `NodeBackend.get_royalty_policy(caller, royalty_policy_digest)`.
  - `GET /agent/v1/allocations/{allocation_digest}` (`operationId=get_allocation`) -> `AllocationResponse` (`allocation_digest`, `royalty_policy_digest`, `bom_revision_digest`, optional `use_receipt_digest`, `utilization_event_digest`, `term_cid`, `checkpoint_seq`, `asset_id`, `exponent`, `gross_amount`, `legs[]` of `AllocationLeg` with micro-unit integer strings, `finalized=True`). Backend: `NodeBackend.get_allocation(caller, allocation_digest)`.
  - `GET /agent/v1/bundles/imports` (`operationId=list_bundle_imports`, optional query `limit: int = 50`) -> `BundleImportsListResponse` (`imports[]` of `BundleResponse`, newest first). Registered before `/agent/v1/bundles/{bundle_id}`. Backend: `NodeBackend.list_bundle_imports(caller, *, limit=50)`.
- **Additive model fields (all optional with defaults):**
  - `MandateRequestInput.per_action_limits: list[ActionLimitView] = []` and `MandateSummary.per_action_limits: list[ActionLimitView] = []`, matching amended `auth.mandate.per_action_limits` (`action_kind`, `asset_id`, `max_amount` integer string).
  - `MandateSummary.mandate_digest: DigestStr | None = None` so receipts can display the mandate digest referenced by a BOM.
  - `AgentEvent.dispute: DisputeNoticeProjection | None = None` carrying structured typed fields for `notice.dispute` (`case_id`, `hold_id`, `asset_id`, `exponent`, `disputed_amount`, `state: OPEN|EVIDENCE_SUBMITTED|RESOLVED|TIMED_OUT`, `deadline_epoch`, optional `alleged_rule`, optional `disposition_digest`).

### 9b. Owner Mesh Surface (`wwaa_services.agent_node.mesh_contract`, snapshot `owner.v1.openapi.json`)

- **New route:** `GET /owner/v1/approval-requests` (`operationId=list_approval_requests`), optional query `status: ApprovalStatusName | None = None`, returning `ApprovalRequestsListResponse` (`requests[]` of `ApprovalRequestSummary`: `approval_request_digest`, `kind`, `account_id`, `status` only — full approval cards remain fetched by digest).
- **New backend & client methods:** `OwnerBackend.list_approval_requests(*, status=None)` (501 on `UnimplementedOwnerBackend`) and `OwnerClient.list_approval_requests(*, status=None)`.

### 9c. SDK (`sdk/wwaa_app_sdk`) & Stub Node (`tests/stubnode`)

- **SDK:** Regenerated `models.py`, `api.py`, and snapshot copy; added `AgentClient.submit_draft_raw(body: bytes, *, idempotency_key: str) -> DraftDecisionResponse` (sends raw bytes unparsed so the node refuses malformed proposals), `AgentClient.get_royalty_policy`, `AgentClient.get_allocation`, `AgentClient.list_bundle_imports`, and `AgentApiError.reason_codes: tuple[ReasonCode, ...]`.
- **Stub node:** Strict stdlib raw-bytes JSON parser on all `POST` routes; named personas (`payer` default, `provider`, `publisher`, or custom `StubPersona` / field overrides) plus `build_act1_provider_stub_node()` scripting Act 1 from the provider side (`request.quote`, `PUBLISH`, `QUOTE_OFFER`, `notice.acceptance`, `hold.updated`, `request.sealed_delivery`, `DELIVER_SEALED`, `OBSERVE`, `HOLD_RELEASE`); public `StubNode.push_event(...)`, `register_royalty_policy(...)`, and `register_allocation(...)`; verbatim preservation of caller-supplied `<namespace>:<label>` values such as `observation_slots`.

### 9d. Amendment 1 Validator Vote Enforcement (`tests/protocol/service_contracts/test_ledger_contracts.py`)

- Updated test-profile `validator.signature` fixtures to include `signing_profile="test-128f"` per Ruling 7 / Amendment 1, and added a negative test verifying that an unmarked `slh-dsa-shake-128f` vote is refused by `FinalizedCheckpointView`, `ValidatorProposalResponse`, and `POST /validator/v1/finals`.

---

## 10. Additions in round 5

All round 5 contract updates are strictly **additive** (no existing route, request field, or status disappeared or changed meaning; every OpenAPI/route snapshot and SDK file was regenerated via `tools/gen_sdk.py` and `tools/gen_service_openapi.py`).

### 10a. Node-Supplied Display Amount Twins (`api_contract.py`, Ruling 17)

- **Format:** Every response model carrying a micro-unit amount `<f>` now carries a required sibling `<f>_display: DisplayAmountStr` matching `^(0|[1-9][0-9]{0,19})\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$`: the exact non-negative decimal value with all six decimal places, a single ASCII space, and the asset's display label from the registry (`KNC` for `knc:fixture:wwaa-poc`), with no rounding and no thousands separator (for example `500.402792 KNC` and `0.000000 KNC`).
- **Authoritative protocol formatter:** Contract models validate the wire shape only and do not format amounts. Real protocol services must produce every `<f>_display` value with `wwaa_core.canonical.format_display(amount: int, asset_id: str) -> str` (change request filed to package `0B` because `wwaa_core.canonical` currently exports `format_amount` only).
- **Request models stay untouched:** `ProtocolTermsInput`, `TermsFeeLine`, `TermsHoldLine`, `TermsRightsDependency`, `AssetLimitView`, and `ActionLimitView` remain input-only models without `_display` fields so applications never format amounts. Dedicated response view models (`PinnedProtocolTermsView`, `TermsFeeLineView`, `TermsHoldLineView`, `TermsRightsDependencyView`, `MandateAssetLimitView`, `MandateActionLimitView`) carry the required `_display` twins on responses.
- **Complete list of added `<f>_display` fields (25 fields across 12 response models):**
  - `MoneyAmount.amount_display`
  - `TermsFeeLineView.amount_display`
  - `TermsHoldLineView.amount_display`
  - `TermsRightsDependencyView.fee_display`
  - `PinnedProtocolTermsView.price_display`
  - `TermsHoldPreview.principal_amount_display`, `carry_amount_display`, `locked_amount_display`
  - `MandateAssetLimitView.max_amount_display`
  - `MandateActionLimitView.max_amount_display`
  - `BudgetBreakdown.limit_amount_display`, `spent_amount_display`, `held_amount_display`, `unknown_amount_display`, `remaining_amount_display`
  - `BalanceEntry.booked_display`, `live_display`
  - `FrozenSliceView.amount_display`
  - `HoldEntry.principal_amount_display`, `carry_amount_display`, `locked_amount_display`, `live_amount_display`
  - `DisputeNoticeProjection.disputed_amount_display`
  - `AllocationLeg.amount_display`
  - `AllocationResponse.gross_amount_display`

### 10b. Unknown Demo Hook Name Answers 404 (`hooks_contract.py`, Ruling 17)

- `NodeFaultRequest.fault` is now a plain `IdentStr` (known names remain documented in `KNOWN_NODE_FAULTS = ("drop_ack_once", "pause_status_follower")` and `NodeFaultName`).
- `POST /demo/v1/faults` documents HTTP `404` `application/problem+json` with `code="NOT_FOUND"` for any unknown fault identifier (malformed non-identifier values still return HTTP `400` `SCHEMA_INVALID`). Regenerated `protocol/schemas/openapi/hooks_node.v1.openapi.json`.

### 10c. Self-Authenticating Evidence on `LedgerOpRequest` (`ledger_node/contract.py`, Ruling 15 & Amendment 4)

- Added `LedgerEvidenceItem(record_type, body)` accepting only frozen core records (`wwap.envelope` of type `obs.cosigned`, co-signed `obs.statement` with `len(att) >= 2`, or `equivocation.evidence`; standalone `obs.cosigned`; standalone Amendment-4 `equivocation.evidence` validated via `wwaa_core.types.validate`).
- Added optional `LedgerOpRequest.evidence: list[LedgerEvidenceItem] = []` (max 32). Documented that submitting an unsigned `vouch.instruction` (`HOLD_SETTLE`, `att: []`) together with co-signed observation `evidence` and no new delegate signature is how a co-signed observation settles a hold (Ruling 15, "One place asks the delegate signer"). Regenerated `protocol/schemas/openapi/ledger_sequencer.v1.openapi.json`.

### 10d. Amendment 5 Reason Codes & Inspector Published Route Snapshot

- Verified `OPERATION_ID_MISMATCH` and `APPROVAL_CONSUMED` appear across every service OpenAPI snapshot, the Local Agent API snapshot, and `wwaa_app_sdk.ReasonCode`.
- Extended `tools/gen_service_openapi.py` to export and drift-check `protocol/schemas/openapi/inspector_pages.v1.routes.json` (schema `wwaa-poc/inspector.routes/1`, listing every live inspector `GET` route's `method`, `path`, `name`, and `content_type`, plus `/static` mount and `docs_disabled: true`) directly from `wwaa_services.inspector.app.create_app`.

### 10e. Stub Node Display Twins (`tests/stubnode/`)

- Every recorded response in `tests/stubnode/act1.py` and `tests/stubnode/server.py` (payer and provider personas, budgets, balances, holds, pinned terms, exposures, allocations, and dispute projections) now serves exact `<f>_display` values verified by an exhaustive recursive SDK test.

---

## 11. Additions in round 6

All round 6 contract updates are strictly **additive**. No response field was removed or renamed, and no existing type was narrowed. `AgentEvent` in Python stays one constructable model with `payload: dict[str, Any]` so apps can keep using `payload.get`. The OpenAPI snapshot now expresses that same object as a kind-discriminated `oneOf`.

### 11a. Typed amount-bearing event payloads (Ruling 17)

Before this round, `AgentEvent.payload` was an untyped object. The snapshot now discriminates on `kind`:

- `hold.updated` → `HoldUpdatedPayload`. Admits the fields the stub and the node already send (`hold_id`, `hold_ids`, `state`, `term_cid`, `principal_amount`, `locked_amount`, `payee_amount`, `demurrage`, `rebate`, `returned`). Each amount is optional. `dependentRequired` requires `<f>_display` when `<f>` is present.
- `receipt.final` → `ReceiptFinalPayload`. Admits `receipt_digest`, `bom_revision_digest` (nullable), `payer_net_cost`, `payee_amount`, `operation_id`, `term_cid`, `checkpoint_seq`, `finality_basis`, with the same conditional display twins.
- `notice.acceptance` → `NoticeAcceptancePayload`. Admits `quote_digest`, `max_total`, `term_cid` (nullable), and `stage` (the stub sends `QUOTE_ACCEPTED`). `max_total` requires `max_total_display`.
- Every other kind, including `request.quote`, `request.sealed_delivery`, `request.observation`, and `request.evaluation`, stays `UntypedAgentEvent` with a free object payload. Those payloads carry no protocol amount, and the stub's request bodies are not the same shape as the node's.

Display strings are `DisplayAmountStr`, produced by `wwaa_core.canonical.format_display` (Amendment 8). The app-test image has no `wwaa_core`, so the stub keeps `format_stub_display` and a protocol-test checks it against `format_display` for every fixture amount the stub serves.

### 11b. Stub Act 1 allocation, observation request, and raw draft bytes

- `GET /agent/v1/allocations/{ACT1_ALLOCATION_DIGEST}` now returns the allocation named by the Act 1 receipt. Its legs are the existing Act 1 integers and sum to `ACT1_TOTAL_LOCKED`.
- After hold confirmation the payer stub emits `request.observation` (`term_cid`, `slot=openstay:checkout_v1`). The provider stub already emits `request.quote` and `request.sealed_delivery` at the host's quote and sealed-door steps. Act 1 does not emit `request.evaluation`.
- `AgentClient.submit_raw_draft(body, *, content_type="application/json", idempotency_key=None)` posts the bytes unparsed. `submit_draft_raw` is unchanged.

---

## 12. Additions in round 7

All round 7 contract updates are strictly **additive**. No field was removed or renamed, and no optional field became required. Each new amount is optional and `dependentRequired` pairs it with its `<f>_display` twin. An amount present without that twin is refused.

### 12a. Memory status `GENESIS_SEEDED` (Amendment 10)

`SpineStatusName` appends `GENESIS_SEEDED` after `STALE`. Inspect spine entries use the same literal, so an inspector stops rejecting a node that reports a genesis-seeded revision. `SubState` is unchanged.

### 12b. Inspect memory chain (ruling 14)

`InspectSpineResponse` gains optional `memory_chain_head` (digest) and `memory_chain_position` (index string). The node fills them from `Store.memory_chain_head()`.

### 12c. Pinned-terms aggregates (ruling 17)

`PinnedTermsResponse` gains three optional amounts the node computes, each with a display twin: `carry_buffer_total` (sum of hold-preview carry buffers), `seller_lien` (total seller carry lien), and `refundable_hold_principal` (principal of the hold line that releases back to the payer).

### 12d. Dispute party amounts

`DisputeNoticeProjection` gains optional `payer_receives_limit`, `payee_receives_limit`, `proposed_payer_amount`, and `proposed_payee_amount`, each with a display twin. The two limits are the most each party can receive under the pinned terms. The proposed amounts are present once a disposition exists. `disputed_amount` and its display twin remain required.

### 12e. Cumulative earnings and per-use royalty shares (Act 2)

`GET /agent/v1/earnings` (`get_earnings`, capability `read`) returns `EarningsResponse`: one `EarningsPayeeTotal` per payee and role (`amount` + `amount_display`) plus optional `commons_demurrage` + `commons_demurrage_display` when that total is not itself a payee leg. `RoyaltySplitWeight` gains optional `per_use_amount` + `per_use_amount_display`, the row's share of the pinned module fee.

### 12f. Sequencer halt details (ruling 20)

`SequencerHealthResponse` gains optional `halted_sequence` (index string), `halted_body_digest` (digest), and `halted_reason_codes` (registry reason codes). All three are absent when the sequencer has not halted.

### 12g. Recorded stub

The Act 1 stub serves the three pinned aggregates, one `GENESIS_SEEDED` procedure revision, party limits on a dispute against an Act 1 hold, `GET /agent/v1/earnings` summed from finalized allocations whose royalty policy is registered, and per-use shares on the Act 2 royalty policy. It does not serve `/inspect` or sequencer `/healthz`.

---

## 13. Additions in round 8

Both additions are strictly **additive**.

### 13a. Operation status is per account (ruling 21)

`GET /wwap/v1/operations/{operation_id}` takes an optional `account_id` query. `SequencerBackend.get_ledger_operation` and `SequencerClient.get_ledger_operation` accept `account_id` and the client sends it only when it is set. With the query, another account's row is 404. Without it, more than one account using the id is 409. There is no separate `GET /ledger/v1/operations/{operation_id}` route.

### 13b. Recorded Act 1 acceptance and hold amounts

The stub's Act 1 `notice.acceptance` events carry `max_total` (the golden locked total) and `max_total_display`. Each Act 1 `hold.updated` event carries `principal_amount` and `locked_amount` with display twins: the secondary hold's figures when `hold_id` names that hold, otherwise the primary hold's figures.

---

## 14. Additions in round 9

Both additions are strictly **additive**. The real engines are proved by NODE, not by this contract snapshot.

### 14a. Hold-line close fields

`TermsHoldLine` gains optional `default_action` (`release` or `settle`), `claim_window_epochs`, and `settle_slot`. `TermsHoldLineView` inherits them. Omitted fields stay omitted, so an existing terms digest does not change. They mirror the frozen core hold line.

`ProtocolTermsInput.bond_ref` is unchanged in shape. A null `bond_ref` binds the caller's own genesis bond (the `BOND_POST` whose principal is this account) only when the account has exactly one such bond. A digest that is not one of this account's genesis bonds is refused with 422.

### 14b. Peer directory

`GET /agent/v1/peers` (`list_peers`, capability `read`) returns `PeersResponse`: the caller's `account_id` and `peers`, each a `PeerEntry` of `account_id` and `node_id` only. It lists genesis owner accounts that have a node, excluding the caller. Mesh addresses stay inside the node.

The recorded stub's `fresh` start mode serves this route with the frozen account ids and starts with no mandate, terms, or episodes. `legacy` recordings stay pre-loaded so current application tests still run. The stub is a recording, not the proof.

---

## 15. Additions in round 10

Both additions are strictly **additive**. The real engines are proved by NODE, not by this contract snapshot.

### 15a. Bond lien released on `hold.updated`

`HoldUpdatedPayload` gains optional `bond_lien_released` (`AmountStr`) and its display twin `bond_lien_released_display`. The pair is in the display-twin map: an event that sets the amount must set the twin. Omitted, both stay omitted. The figure is the bond lien returned to free bond when the primary hold settles (golden Act 1 primary `313418`, displayed `0.313418 KNC`).

### 15b. Reconcile and the first OPEN hold

`operation.updated` is also emitted when reconcile changes a stage, with payload `{operation_id, action_kind, stage, decision, reconciled: true}`, and on the sender after DELIVER_SEALED. The outcome of an operation, its history row and this event are saved together, once. If a poll has settled a payment before its confirmation is saved, the operation remains `SETTLED` and no `CONFIRMED` follows `receipt.final`; reconcile then adds the ledger's receipt and the spending record without an event, except to a payment that the node took over from another one. If a node finds at its start that an earlier version has signed two different statements about one observation, the operation whose statement does not stand gets the reason code `EQUIVOCATION_PROVEN` if it does not have it yet, with one `operation.updated`. Its payload is `{operation_id, reason, hold_id, observation_slot}`, without a stage, because none has changed. Later outcomes keep the code. Redelivery of that operation is refused with the same code.

`hold.updated` with `state: OPEN` is emitted on the payee's node the first time the ledger reports a known hold OPEN. Its verification has `verified: false` and `checkpoint_seq: null`: the ledger does not name a checkpoint for the opening, and the event cannot wait for one.

`policy.epoch_changed` does not wait for a checkpoint either. Its verification has `verified: true` and names a checkpoint only if the node has checked the signatures of a checkpoint at or above the one that the ledger names for the change, and later than the one at which it still saw the account without the change. Otherwise it has `verified: false` and `checkpoint_seq: null`. The event is saved together with the mark that the change is applied, once. If the node stops before that, it finishes a key change the next time it reads its account for a draft or lists its approvals, and a `client.rebind` when the owner sends the approval again.

For all these events and for `receipt.final`, a checkpoint counts only if it is not older than the newest one that the node had accepted when it asked for it. The node remembers that number across a restart.

No new field is added for `reconciled` or for `OPEN`: both already fit the existing payload and `HoldStateName`.

---

## 16. Additions in round 11

The addition is strictly **additive**. The ledger journal computes the figure; this contract only carries it.

### 16a. Bond lien released on the hold read

`LedgerHoldResponse` (`GET /ledger/v1/holds/{hold_id}`) gains optional `bond_lien_released` (`AmountStr | None`, default null). It is the amount of the payee's bond lien released when this hold reached a terminal state (`HOLD_SETTLE`, `HOLD_RELEASE` or the time-limit default), as the ledger journal computed it (`wwaa_ledger` `HoldResult.bond_release`). It is null while the hold is open or when the hold carried no lien. A payload that omits the field still validates. The model stays strict (`extra=forbid`).

### 16b. Open claims on the hold read

The same response gains `open_claims`, a list of `{account_ref, amount}` with an empty default. It holds what each party is still owed when a hold closed with less than it owed (ruling 20 as amended): the unpaid part of its award and, when the disposition named a fault of the payee, the part of the payer's restitution that the lien could not pay. The journal computes it and stores it on the hold row. No operation pays such a claim.

### 16c. A coverage breach is a state of its own

`LedgerHoldStateName` and `HoldStateName` gain `COVERAGE_BREACH`. A hold that closed with less than it owed has this state, whatever operation closed it (ruling 20 as amended). It is final, and it is neither settled nor returned.

- `LedgerOpenClaim` gains `secured_amount`, the part of the claim that a lien or bond still secures. It is `0` in this ledger.
- `HoldEntry` gains `open_claims`: `account_ref`, `amount` and `secured_amount`, each amount with its display twin. The list is empty for every other state.
- `HoldUpdatedPayload` gains optional `breach_open` and `breach_secured` with display twins, for this state only. Both parties' nodes emit the event.
- The payment operation keeps its stage, its `exposure` becomes empty and no `receipt.final` follows.

A new value in an existing list of states is not strictly additive: an application must not treat an unknown final state as settled.

### 16d. The figures of a closed hold are the ledger's postings

`hold.updated` for a closed hold waits until the ledger's journal accounts for the whole locked amount and the node has checked the signatures of a checkpoint whose sequence covers all those journal rows. The event names that checked sequence. Until then the stored hold, budget and payment keep their prior state, and a later poll tries again. A `RELEASED` hold that was divided by a disposition or refunded after a breach also carries `payee_amount` and, when the ledger names it, `bond_lien_released`. A plain release carries neither, as before. `rebate` is only the unused carry that a settlement gave back; if a `SETTLED` hold had returned money before, `returned` names it. `payee_amount` is what the payee's own account got. A recipient of a rights fee is not named. A payout that is not in a checkpoint yet is not reported.

`JournalEntryView` gains optional `payer_amount` (`AmountStr | None`, default null). It is what the payer of a hold got from this transaction as its payer. A share of the rights fee that the same account earned is not in it; the postings do not say which credit is which. It is null for a transaction that pays nothing out of a hold. A node needs it to name the cost of a purchase and reports no figures without it. The model stays strict, so an older reader refuses the page with an error that names the field. A newer node writes a warning if an older ledger does not send it. Update the ledger, the nodes and the inspector together.

`receipt.final` follows the closing events once the node has verified the signatures of a checkpoint that covers the journal rows of every hold in the payment. Until then the payment keeps its stage, and every poll tries again.

### 16e. A proposal can name the payee's fault

`DraftProposedParams` gains optional `fault_authority_id`. It is valid only in a `DISPUTE_SUBMIT` draft that proposes or accepts a disposition (`in_reply_to` is set), and only with the payee of the hold as its value. Both drafts must name it, and the payee's draft must also name the proposal in `disposition_digest`. The payee's application gets an `episode.captured` event with `envelope_type` `dispute.disposition`. For a disposition the event also carries `disposition_digest`, `term_cid`, `hold_id`, `held_amount`, `fault_authority_id` and `max_fault_cost`. The application should show them to its user before it accepts. No code emits `notice.dispute`, and the three reference applications do not offer the field. `returned` in `hold.updated` contains what the lien restored.

The owner is asked when the fault can cost more than the mandate's limit has left (ruling 20):

- The draft answers `INDETERMINATE` with `sub_state` `NEEDS_APPROVAL`, reason `APPROVAL_REQUIRED` and an `approval` handoff, as other approvals do. Nothing is signed and nothing is reserved. While the question is open, other drafts that need the owner for a fault on the same hold get the same question.
- After `approval.resolved` the application sends the same draft again, with the same `proposal_id` and a new idempotency key. Another draft needs its own approval. A changed proposal does too. After a new policy epoch an approval that was not used is void, although the handoff still says `APPROVED`: the application then sends a new draft with a new `proposal_id`.
- The border refuses a proposal whose `max_fault_cost` is not the amount that the node works out itself, with `BUDGET_EXCEEDED`. The application hears nothing of it.
- A refused proposal answers `DENY` with `GRANT_RESTRICTED`. An expired signature of the payer answers `VALIDITY_EXPIRED`.
- `ActionApprovalCard` gains optional `disposition`, the record that the intent binds. The console shows the fault only from a record whose digest, party, terms and amount agree with the signed intent, and refuses the card otherwise. It no longer accepts an `ACTION_APPROVAL` that shows only the digest of an intent.
- `LedgerOpResponse` and `LedgerOperationStatusResponse` gain optional `fault_cost`. `LedgerHoldResponse` gains optional `reference_amount`, `limit_epoch` and `funded_epoch`, from which a node works out the highest cost.
- `GET /owner/v1/approval-requests` also returns `open_amounts`: what the node has set aside for operations without a final result, oldest first, with `account_id`, `operation_id`, `action_kind`, `stage`, amount, `since_epoch` and `approved_by_owner`. The console shows them in the owner's inbox, also when it cannot reach the ledger. It then asks the nodes that the genesis file names for that owner, and the standby nodes. Nothing signed covers the list, and the page says so. The page gives the age in hours of the ledger's clock while the ledger answers. No service knows a calendar date for an epoch.
- The signer's request for a WWAP envelope gains optional `owner_approval` and `owner_approval_signature`. They come together, and only with an authorization of kind `APPROVAL`.

---

## 17. Status and redelivery are separate requests

`POST /agent/v1/operations/{operation_id}/reconcile` only asks the effect owner what happened. It sends no stored message, for any action kind. The result stays `UNKNOWN` when there is no clear answer.

`POST /agent/v1/operations/{operation_id}/redeliver` is new. The body is `RedeliverRequest`: `intent_digest` (the `action_intent_digest` of the operation) and `confirm_execute: true`. The node looks up the outcome first. It sends the stored signed bytes once, under the same operation ID, only if the operation is still `UNKNOWN` and its authority is still current. This can be the first execution. A refusal sends nothing.

The `action_intent_digest` of a signed operation is that of the evaluation that was signed, the same one that the signer writes into its log. It is saved together with the signed message and never changes afterwards. Before that, a new evaluation of the same draft can replace it, for example after a stop of the node.

Sending the same draft again sends nothing either. If the first request ended before its answer was stored, the repeated one returns `UNKNOWN`, and `redeliver` decides. An answer that the node cannot read counts as no answer.

One case has no `redeliver`, because no key of the node signs it: the settlement of a hold by a co-signed observation. The node stores it with its evidence before it sends it. If it stops in between, its next status poll asks the ledger, and sends the same bytes again only if the ledger does not know the operation.

The payee's node may also stop after it has stored both signatures and before it has stored the settlement, or be unable to read the status or the hold at that moment. Its next status poll then settles the hold, after it has checked both signatures again at the current ledger epoch. No key of the node signs this either. An observation whose hold the node does not know yet waits without a ledger call of its own. If a signature is not valid yet, because the hour has changed meanwhile, or the database is locked before the settlement is stored, the next poll tries again. If the database is locked at another moment, while the second signature is recorded or directly after the settlement is stored, the next start of the node does it. If the signatures do not verify for another reason or the hold is closed, the node tries once and then not again before its next start. The payer's node never settles.

An operation is stored as `RESERVED` before it is signed. If the node stops in between, nothing was sent, and the same draft still completes the operation, with one signature. If that draft never comes, the operation ends without it:

- When the ledger epoch reaches the draft's own `expires_at`, the next status poll ends the operation as `DENIED` with `MANDATE_EXPIRED`. Nothing else ends it earlier, neither the end of the mandate nor, for an admitted fault, that of the payer's signature. The same draft gets its refusal then, and that frees the amount too.
- When the owner's account is exported to another client, the node ends every such operation that it finds then, as `DENIED` with `WRITER_FENCED`, also before its draft expires. It does so once the mandate allows the export, even if the export is then refused for another reason.

The owner has the reserved amount back in the limit, the entry in `open_amounts` is gone, and the application gets one `operation.updated`. The same draft then returns this answer. To try again, the application sends a draft with a new `proposal_id`. A request that still waits for the signer at that moment sends nothing and gets the same answer. It also sends nothing if the same draft has come again meanwhile and the operation now rests on another reservation or waits for the owner. The application chooses `expires_at`, so a draft that expires late keeps its reservation late.

An operation with signed bytes never ends like this, because somebody may have received them. No clock frees its amount, and it still stops the export. An operation that an earlier version left `RESERVED` has no stored expiry. It ends with the same draft or with the export.

The OpenAPI document names its specification edition in `info.x-specification-edition`.

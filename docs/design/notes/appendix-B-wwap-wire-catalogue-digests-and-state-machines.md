## Appendix B - WWAP wire catalogue, digests and state machines

### B.1 Envelope `wwap.envelope/1` [poc]

`{v, type, payload, att:[{ctx, alg, key_id, sig}]}`

- `payload`: immutable typed object; excludes its own digest and signatures [spec p.555].
- `att[]`: detached signature block, outside every digest [spec p.496]. Co-signing = several entries over one `payload_digest`, each with its own `ctx` [spec p.497].
- `sig = Sign(sk, "WWAA-POC/v1/sig" || 0x00 || JCS(ctx))`, pure mode, empty context string [poc].
- `ctx` keeps all 14 fields [spec p.443]: `protocol_id`, `profile_version`, `suite_id`, `execution_domain_digest` (mesh id, genesis checkpoint, asset registry), `account_id`, `policy_epoch`, `authority_id`, `purpose`, `audience`, `operation_id` (original, stable across retries), `nonce`, `validity_and_fence` `{not_before, expires_at, writer_fence}`, `keyset_commitment`, `payload_digest`.
- Border order [poc]: size bounds; known `type`, no unknown critical field [spec p.369]; `payload_digest`; audience, expiry; `policy_epoch` against a fresh watermark (stale gives INDETERMINATE [spec p.111]); replay (changed digest gives 409); signature last. Accepted envelopes become Episodes, never beliefs.
- Errors: `application/problem+json` with `code, operation_id, retryable` [spec p.470].

### B.2 Digest rules

| Rule | Definition | Source |
|---|---|---|
| Object | `D(T,o) = SHAKE256(tag(T) || JCS(o), 64)`; text form `s512:<128 hex>` | [brief] [spec p.441] |
| Tag | ASCII `WWAA-POC/v1/<T>` + `0x00`; one per object type; unregistered tag rejects | [poc] |
| Merkle leaf | `SHAKE256(0x00 || JCS(leaf), 64)` | [spec p.485] |
| Merkle node | `SHAKE256(0x01 || L || R, 64)`; largest-power-of-two split; last leaf never duplicated | [spec p.94] |
| Merkle root | `SHAKE256(tag(merkle-root) || U64BE(n) || tree, 64)` | [spec p.485] |
| Money | `{asset_id, exponent, amount:"<integer>"}`; no JSON floats | [spec p.496] |

### B.3 Message types

Signers: D = hot delegate via isolated signer, L = ledger sequencer, C = cold root, A = adjudicator.

| Type | Key fields | Signer | Source |
|---|---|---|---|
| `route.manifest` | profiles, keys, KEM public key | D | [spec p.101] |
| `route.advert` | revision, topic, coarse_scope, availability_hint, app_synopsis (opaque) | D | [spec p.249] |
| `route.interest` | topic_prefix, coarse_scope, limits | D | [spec p.101] |
| `commerce.quote_request` | advert_ref, resource_class, interval, quantity, usage_intent | D | [spec p.101] |
| `commerce.quote` | lines, total, amount_breakdown_digest, term_cid, reservation_ref, expires_at | D | [spec p.496] |
| `commerce.acceptance` | action_intent, authorization, dispatch_envelope, quote_digest, max_total | D | [spec p.555] |
| `commerce.order_ack` | order_id, quote_digest, acceptance_digest, state_version | D | [spec p.496] |
| `vouch.hold_request`, `vouch.hold_ack` | hold_id, class (PAYMENT, DEPOSIT, BOND, PROVISIONAL), money, term_cid, max_hold_epochs | D; L | [spec p.275] [brief] |
| `vouch.instruction` | hold_id, op (CAPTURE, RELEASE, REFUND), amount, basis_digest | D | [spec p.275] |
| `vouch.allocation` | utilization_event_digest, royalty_policy_digest, bom_revision_digest, shares | L | [spec p.416] [user] |
| `vouch.receipt` | as p.463: accepted_contract, allocation_digest, status, finality_basis | L | [spec p.463] |
| `access.release` | order_ref, party, resource_ref, valid_interval, revocation_rule, kem_ct, aead_nonce, aead_ct | D | [spec p.279] [brief] |
| `obs.statement` | subject_ref, role, kind, observed_at, measurements_digest, previous | D, co-signed for two roles | [spec p.497] |
| `completion.attestation` | predicate_digest, inputs_digest, procedure_digest, result | named evaluator | [spec p.377] |
| `completion.decision` | predicate_digest, result (SATISFIED, PARTIAL, NOT_SATISFIED, INDETERMINATE) | decision_authority | [spec p.559] |
| `rights.terms`, `rights.grant` | actions, duties; grant as p.510 | D | [spec p.510] |
| `rights.utilization_event` | usage_policy_digest, result_digest, bom_revision_digest, quantity | D | [spec p.524] |
| `rights.use_receipt` | predicate_use_receipt | L | [spec p.566] |
| `auth.mandate` | as p.555 plus parent_mandate_digest; child scope must be a subset | C; D only when attenuating | [spec p.555, p.109] |
| `auth.policy_update`, `auth.status` | account_policy_state; watermark sequence, expiry | C; L | [spec p.576] |
| `dispute.case_intent` | as p.559 | D | [spec p.559] |
| `dispute.provisional_hold` | as p.559; owner_ack_digest | A, acked by L | [spec p.378] |
| `dispute.disposition` | awards, case_cost, release; sum equals the held amount | A | [spec p.380] |
| `op.status` | operation_id, request_digest, stage, receipts, retryable | D | [spec p.431] |
| `bundle.manifest` | snapshot_watermark, items_root, pending and UNKNOWN operations, holds, disputed slices, writer_fence, completeness_label | D; cutover by C | [spec p.370] |

### B.4 Terms; `term_cid = D(terms, Terms)` [spec p.369]

`Terms/1 = {schema, hash_suite, asset_registry_digest, provider, price, fees[], all_in_total, holds{payment, deposit{amount, release_predicate_digest, waiver_predicate_digest}, max_hold_epochs}, completion_predicate_digest, dispute_policy_digest, rights_dependencies[{license_digest, royalty_policy_digest, bom_revision_digest, fee, payer}], bond_ref, critical_extensions[], app_terms}`

- `max_hold_epochs` [brief]; `rights_dependencies` [user] [spec p.416]; `app_terms` is opaque, size-bounded, hashed, never interpreted by protocol code [user].
- Terms never contain a later quote, grant or receipt digest; quote, acceptance, grant, holds and case carry the same `term_cid` [spec p.369].

### B.5 CompletionPredicate [spec p.559]

| Field | Type 2 OPTIMISTIC | Type 1 DETERMINISTIC |
|---|---|---|
| procedure_or_proof_digest | null | promoted Procedure revision digest |
| observation_roles | provider, consumer | evaluator |
| decision_authority | provider authority | named evaluator authority_id |
| notice_challenge_policy | 86,400 s from the recorded END observation | none |
| timeout_effect | release only with END observation and no admitted challenge [spec p.377] | n/a |
| unknown_behavior | hold stays, INDETERMINATE | hold stays, INDETERMINATE |

### B.6 State machines

Every transition is a compare-and-set on `state_version` [spec p.275].

| Machine | States | Source |
|---|---|---|
| Order | DRAFT → PREPARED → ACCEPTED → CLOSED; REJECTED; CANCEL_REQUESTED → CANCELLED | [spec p.275] [poc] |
| Payment hold | RESERVED → AUTHORIZED → CAPTURE_PENDING → CAPTURED; or RELEASED; UNKNOWN never released on timeout | [spec p.275] |
| Refund | REFUND_AUTHORIZED → PENDING → CONFIRMED; UNKNOWN | [spec p.275] |
| Dispute | ALLEGATION_ADMITTED → PROVISIONAL_HOLD → SCOPED_EVIDENCE → REVIEW_READY → DECIDED → DISPOSED; hold covers the disputed slice only | [spec p.378, p.380] |
| Fulfilment | PLANNED → RESERVED → DISPATCHED (access released) → DELIVERED (END observation) → completion decision | [spec p.275] |
| Deposit | WAIVED; or HELD → REVIEW_WINDOW → RELEASED; or CLAIMED → disposition | [brief] |

### OPEN RISKS

- liboqs-python identifiers and context-string support for SLH-DSA differ by version; pin the build and commit known-answer vectors before parallel work starts.
- 128f signatures are 17,088 bytes (about 23 KB base64) per attestation; 128s signing latency threatens the 60-second budgets.
- The spec cites a "master envelope profile" (p.496) but we found no field-level schema; this envelope is our invention.
- Tag and type registries need one owner file under `protocol/schemas`, or parallel agents diverge silently.
- "Loses bond" must run through `dispute.disposition`: the spec requires a finding before forfeiture (SYS-020 p.163) and bars test-driven bond seizure (CLI-023 p.371).

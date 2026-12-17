# WWAP exchange for the OpenStay booking flow: spec findings, message catalogue and state machines

Sources: spec PDF pages as cited; site field guide at `https://thehigherintelligenceagency.com/field-guide/…`. No page tried to instruct me. I wrote no files; the harness auto-saved three oversized stdout results under the session's `tool-results` directory.

## 1. Profile family and envelope

| Profile (version) | Purpose | Page |
|---|---|---|
| WWAP-2.0; wire `wwap-reference-0.2-proposed` | Exchange, rights/grants, price/scarcity, PER exports, error semantics | [p. 34], [p. 461] |
| WWAP-ROUTE/1.0; `wwap-route-reference-0.1` | Advertisements, discovery, referrals; cannot authorize spending or delivery | [p. 247], [p. 471] |
| WWAP-RIGHTS/1.0 | Offered uses, pinned terms, release decision | [p. 105] |
| WWAP-SCARCITY/1.0 | Finite disclosure editions | [p. 114] |
| WWAP-PRICE, WWAP-WEIGH (no version found) | Quotation policy; evidence weighing | [p. 216], [p. 240] |
| WWAP-COMPUTE/1.0 | Model execution jobs | [p. 259] |
| WWAP-COMMERCE/1.0, WWAP-LOGISTICS/1.0 | Orders, stays, rides, case process; custody | [p. 271] |
| WWAP-LABOR/1.0, WWAP-CARE/1.0, CARE-ELIGIBILITY/1.0, WWAP-ECOLOGY/1.0 | Work, care, eligibility, stewardship | [p. 518], [p. 292], [p. 302], [p. 313] |
| WWAP-ENCLAVE/1.0, WWAP-BORDER/1.0 | Internal policy; external admission and funding | [p. 166], [p. 174] |
| WWAP-EXECUTION-ATTESTATION/1.0, WWAP-PER/1.0, WWAP-EXECUTION-ZK/0.1 (research) | Portable work evidence | [p. 182], [p. 192], [p. 185] |
| WWAP-ARCHIVE/1.0, WWAP-PARTITION/1.0, WWAP-DISPUTE/1.0 | Custody; offline certificates; completion, scoped holds, panel, appeal | [p. 357], [p. 372], [p. 377] |
| WWAAA-CLIENT/1.0 (adjacent) | Proposal isolation, pinned terms, active-state exit | [p. 366] |

**Envelope.** There is no single normative WWAP envelope; the appendix JSON is illustrative ("Placeholder digests are not valid signatures or conformance vectors" [p. 461]). What the spec does fix:
- Signed material pins schema/profile/version, canonicalization, hash and signature suite, issuer, audience, expiry and domain separator. Unknown critical semantics are rejected [p. 36].
- Canonical JSON is JCS, carried in JWS [p. 103]. Signatures are detached, and digests exclude self-digests and signatures [p. 496], [p. 510].
- Money is `{asset_id, exponent, amount}` with amount as an integer string [p. 36].
- The PQ canonical message is `M = {protocol_id, profile_version, suite_id, execution_domain_digest, account_id, policy_epoch, authority_id, purpose, audience, operation_id, nonce, validity_and_fence, keyset_commitment, payload_digest}` [p. 443].
- Client records [p. 555]:
  - `action_intent = {client_profile:"WWAAA-CLIENT/1.0", original_operation_id, principal_id, delegate_id, recipient_authority_id, endpoint_binding, action_kind, purpose, data_scope_digest, payload_digest, procedure_digest, runtime_profile_digest, execution_params_digest, term_cid, prior_offer_or_contract_binding, all_in_asset_limits, source_manifest_digest, audience, nonce, expires_at}`
  - `authorization = {action_intent_digest, mandate_or_approval_binding}`
  - `dispatch_envelope = {action_intent_digest, authorization_digest, reservation_ack_digests, current_policy_fence, dispatch_expiry}`

**PoC envelope [my proposal].** `{type, profile, schema_version, issuer, audience, original_operation_id, nonce, issued_at, expires_at, policy_epoch, payload_digest, body}` plus detached `{suite_id, key_id, sig}`, with one domain separator per `type`.

**Endpoints [p. 101].** `POST /wwap/v1/route/interest`, `GET /wwap/manifest`, `POST /wwap/v1/quotes`, `POST /wwap/v1/consultations`, `GET /wwap/v1/operations/{id}`, `GET /wwap/v1/notifications`, `POST /wwap/v1/vouches`, `POST /wwap/v1/reports`.

## 2. Separation of facts, term pinning, completion, hold limits

- **Boundaries.** COM-001 keeps discovery, commercial acceptance, payment/clearing, custody observation and SPINE admission separate in records, APIs and UI [p. 271]. Capacity holds and money holds are distinct records [p. 82], [p. 116].
- **Stay stages.** Discover; Quote and reserve; Authorize and confirm ("inventory -> financial authorization -> submission"); Release access; Observe and remedy; Cancel, refund or move. "Check-in/out, completion, deposit release and damage findings have separate state and contest windows" [p. 279].
- **Quote.** COM-004: a binding quote covers scope, lines, reservation references, all-in totals, cancellation and inspection terms, and expiry. Its canonical form is hashed, and acceptance binds that digest plus the mandate [p. 274].
  - Commerce quote fields: `type:"wwap.commerce.quote"`, `quote_id`, `buyer_scope`, `lines`, `total`, `amount_breakdown_ref`, `terms_digest`, `delivery_contract_ref`, `reservation_ref`, `expires_at` [p. 496].
  - Acceptance fields: `quote_id, quote_digest, idempotency_key, request_digest, max_total, funding_entitlement` [p. 462].
  - `accepted_contract = {kind:"FIXED_QUOTE", quote_digest, acceptance_digest}` [p. 510].
- **term_cid.** It identifies canonical terms under a pinned schema, canonicalization and hash suite. It includes rights/royalty references, fees and limits, the asset registry, completion and dispute policies, status/maturity rules and critical extensions [p. 369].
  - CLI-013: quotes, grants, actions and accepted service records bind the same `term_cid`; terms "cannot hash future receipts".
  - CLI-015: unknown critical semantics fail before acceptance and are never stripped.
  - It supplements `license_digest`, quote, acceptance and grant references; it does not replace them [p. 369].
- **CompletionPredicate.** Types are 1 DETERMINISTIC, 2 OPTIMISTIC, 3 ADJUDICATED [p. 377].
  - Record: `{type, unit_scope, procedure_or_proof_digest, evidence_policy_digest, observation_roles, decision_authority, unknown_behavior, notice_challenge_policy, timeout_effect, surviving_remedies, dispute_policy_digest}` [p. 559].
  - `completion_predicate_digest` and `dispute_policy_digest` are pinned before acceptance (DSP-001).
  - OPTIMISTIC needs a recorded delivery observation plus a challenge window; "A bare timeout with missing evidence is not successful delivery" [p. 377].
- **Hold limits.** The spec gives no numeric default. It requires:
  - capture timing, renewal consent, funded holdback and release conditions specified in advance [p. 275];
  - an unaccepted hold may expire only when no effect was initiated [p. 116];
  - unused holds are released only when no effect is uncertain [p. 344];
  - the quote's `reservation_id` is not automatically a money hold [p. 462].

## 3. Idempotency and UNKNOWN

- **CORE-04.** Every effectful request binds a scoped operation key and canonical digest before cache or mutation; changed-body replay fails [p. 37].
- **CORE-09.** Unknown external effects are not released on a local timeout [p. 38].
- **INV-ORIGINAL-OPERATION / CORE-04,09,48.** "A scoped operation and canonical request have at most one admitted logical effect; retries and UNKNOWN effects preserve their original identity, encumbrances and permitted recovery" [p. 458].
- **Keys.** Unique on `(tenant, principal, command_id)`. An exact replay returns the operation; a changed digest conflicts [p. 496], [p. 274]. A retry uses a new proof ID with the original idempotency key [p. 102].
- **Recovery.**
  - "Timeout after dispatch becomes UNKNOWN. Query the original operation before retrying" [p. 274].
  - COM-006: a recovery worker uses the original merchant request key [p. 274].
  - Status comes from `GET /wwap/v1/operations/{id}`; pending work returns 202 `OPERATION_PENDING` [p. 470].
  - Driver observations are ACCEPTED / PENDING / REJECTED / UNKNOWN [p. 469]. Typed codes are `PAYMENT_UNKNOWN` and `EXECUTION_UNKNOWN` [p. 256].
  - Errors use `application/problem+json` with `code, operation_id, retryable, evidence_ref` [p. 470].
- **Fixtures.** FLW-T04, lost booking or payment acknowledgement: "no second booking, charge or timeout release" [p. 580]. A worked booking example uses a 3,000-cent mandate and a 2,800-cent quote [p. 436].

## 4. Rights and per-use payment

- **Action vocabulary.** consume, quote, publish synthesis, redistribute, delegate, remote process, train, evaluate, publish evaluation; "a generic AI-use flag is insufficient" [p. 107]. RGT-004 evaluates training separately from evaluation. CORE-13: no profile silently creates training or redistribution rights [p. 39].
- **Flow.** Catalog (hint, not grant), then `usage_intent`, then a signed quote pinning `license_digest` and `royalty_policy_digest`, then acceptance, then `grant_id`/`grant_digest`, then answer and receipt carrying the same references [p. 106], [p. 101].
  - Grant fields: `rights_profile, grant_id, issuer, subject, resource_scope, license_digest, accepted_contract, usage_intent_digest, parent_grant_id, delegation{allowed, remaining_depth}, obligations_digest, not_before, expires_at` [p. 510].
- **Decision.** ALLOW / DENY / INDETERMINATE; an absent grant is not implicitly public [p. 107].
  - Codes: `GRANT_RESTRICTED`, `RIGHTS_UNVERIFIABLE`, `RIGHTS_INCOMPATIBLE`, `UNSUPPORTED_RIGHTS_PROFILE` [p. 113].
  - RGT-007: scopes intersect and are never unioned [p. 108]. RGT-005: delegation attenuates per branch [p. 109].
- **Per-use pay.**
  - CORE-20: a royalty binds accepted terms, one eligible service event and a finite funded allocation [p. 40].
  - RGT-009: only accepted licence obligations compile into the VOUCH allocation graph; 70/28/2 is an optional template, not duplicated per hop [p. 108].
  - The receipt carries `utilization_event_id`, `allocation_digest` and `royalty_policy_digest` [p. 463].
  - RGT-006: quota use needs idempotent keys [p. 109].
- **Edge is not royalty.** RGT-008: "DERIVED_FROM and ORIGIN matches MUST NOT create a payment right or a legal finding" [p. 108]. There is no royalty because "an answer cites the same source twice" [p. 109]. "Reuse does not automatically create a royalty entitlement" [p. 13].
- **Enforcement limit.** Once plaintext is delivered, the protocol cannot force deletion or detect all copying [p. 105].
- **Fee arithmetic [my proposal].** On a 10 KNC fee at exponent 6: 7,000,000 / 2,800,000 / 200,000 base units; the upstream pool splits 1,680,000 / 1,120,000.

## 5. Disputes

- **Intake** [p. 378]: ALLEGATION_ADMITTED, then PROVISIONAL_HOLD, then SCOPED_EVIDENCE, then REVIEW_READY.
  - DSP-005: reports are separate from holds.
  - DSP-006: a hold is scoped, reasoned and reviewable, and its expiry "governs that hold only".
  - "Money owner separately ACKs exact funds; absence is not a freeze" [p. 559].
- **Records** [p. 559]:
  - `case_intent = {profile:"WWAP-DISPUTE/1.0", case_id, original_operation_id, service_ref, terms_digest, completion_predicate_digest, alleged_rule, affected_scope, initial_evidence_commitment, reporter_authority_or_channel}`
  - `provisional_hold = {case_intent_digest, decision_authority, reason, asset_id, exponent, amount, affected_obligations, owner_ack_digest, expires_at, extension_release_policy, appeal_ref}`
  - `evidence_view`
- **Panel** [p. 379], [p. 560]: selection is frozen before randomness. The ballot is `commitment = SHA256(canonical({context: ballot_context, verdict, remedy_digest, salt: random_32_bytes}))` with domain `"wwap-dispute-vote/1"`. Outcomes include INCONCLUSIVE and INSUFFICIENT_PANEL.
- **Deposits do not buy verdicts.** "Stake can cover exposure; it does not buy truth" [p. 379]. No universal 2x appeal bond (DSP-015). Reviewer forfeiture needs a separate misconduct decision (DSP-017) [p. 380]. COM-013: ordinary reports need no penalty [p. 278].
- **Appeal and remedy** [p. 380]: DECIDED, then APPEAL_ADMITTED, then independent reconsideration, then disposition; DSP-018 conserves per asset.
  - Finite example: of USD 1,000, the hold affects 600 and 400 follows its own conditions; the disposition is 250 compensation + 50 case cost + 300 release.
  - A decision cannot reverse a finalized external transfer [p. 275].
- **Mapping [my proposal].** 100 KNC damage hold: 50 undisputed released, 50 under `provisional_hold`.

## 6. Portability and exit

- **Name.** "Active-state bundle" [p. 370], [p. 593]. The brief's term exists, with different capitalization.
- **Contents** [p. 370]:
  - contracts and execution: terms, attachments, schemas, grants, mandates;
  - evidence and PER;
  - pending obligations: "Original operation and provider IDs, requests/digests, reservations, open escrows, disputed slices, financial/capacity UNKNOWN states and recovery/status locators";
  - custody and keys;
  - cutover state: snapshot watermark, catch-up, rebinding decision, exclusive writer fence.
- **Rules.**
  - CLI-018: preserve permissions, signatures, status and pending duties.
  - CLI-019: key or client changes "MUST NOT release uncertain holds, reset idempotency or launch replacement effects".
  - CLI-020 / CLI-024: demonstrate with two independent implementations [p. 371].
  - CORE-16 [p. 39], CORE-51 [p. 61], DEC-112 [p. 62].
- **Exit drill** [p. 21]: move to a second client and relay with a paid consultation, restricted grant, pending refund and disputed booking. Fixtures: CLI-T09 [p. 556], ST-T05 [p. 561], step 8 [p. 383].
- **Page 364** covers identity and key recovery, not client switching. NET-018: recovery cannot reset escrow, payables or pending disputes.
- **Constitution Art. I**: switch providers mid-transaction with escrows and disputes intact [site `/field-guide/mesh-streets-and-constitution/`, citing Const. p. 3].

## 7. Lodging example and privacy

- **Discovery.** Publish area, amenities, occupancy and availability hints. Keep "exact unit, identity documents, presence and access codes out of public routes/synopses" [p. 279]. V0 default is coarse discovery with named-recipient quotation [p. 272].
- **Calendar.** COM-014: one calendar authority. COM-015: all intervals or none [p. 499].
- **Access.** The capability "binds booked party, unit, valid interval and revocation rules". The adapter declares lock enforcement. "A shared static code cannot claim person-bound access or immediate offline revocation" [p. 279]. COM-016: wrong-recipient and early release fail. COM-020: access secrets have scoped release and retention [p. 499].
- **Sensor evidence.**
  - A video digest proves byte correspondence, not an unstaged scene or liability [p. 279].
  - COM-017: "A clean video hash cannot automatically deny a supported claim" [p. 499].
  - CORE-23: observations stay evidence [p. 40].
  - Missing telemetry cannot defeat a credible claim [p. 312].
- **Record groups** [p. 499]: Resource/calendar; Booking/dispatch; Offer/assignment; Access/trip evidence; Remedy/coverage.

## 8. Message catalogue [my proposal unless tagged]

| # | Message | Spec anchor |
|---|---|---|
| 1 | `route.interest` → referral (coarse area only) | [p. 471] |
| 2 | `manifest` (profiles, keys, `rights_discovery`) | [p. 461] |
| 3 | `commerce.quote_request` (dates, occupancy, `usage_intent`) | [p. 272] |
| 4 | `wwap.commerce.quote` (unit, UTC intervals, itemized total, `term_cid`, `completion_predicate_digest`, `dispute_policy_digest`, `reservation_ref`, `expires_at`) | [p. 496], [p. 279] |
| 5 | DraftIntent → `action_intent` → `authorization` → `dispatch_envelope` | [p. 555] |
| 6 | `acceptance` (`quote_digest`, `idempotency_key`, `request_digest`, `max_total`) | [p. 462] |
| 7 | `vouch.reserve` ×2 (stay 400, damage 100) → owner acks | [p. 125] |
| 8 | `order.accepted` (`accepted_contract`) | [p. 510] |
| 9 | `access.release` (KEM ciphertext; party, unit, interval, revocation, enforcement profile) | [p. 279] |
| 10 | `observation` (check-in, check-out, turnover report with `measurements_digest`) | [p. 497] |
| 11 | `completion.notice` → challenge window → `vouch.capture`, `vouch.release` | [p. 377] |
| 12 | `operation.status` | [p. 101] |
| 13 | `rights.quote`, `rights.grant`, `vouch.receipt` (`utilization_event_id`) | [p. 463], [p. 510] |
| 14 | `case_intent`, `provisional_hold`, `evidence_view`, ballot commit/reveal, decision, appeal, disposition | [p. 559], [p. 560] |
| 15 | `active_state_bundle` manifest, cutover fence | [p. 370] |

## 9. State machines

- **Order** [p. 275]: DRAFT → PREPARED → ACCEPTED.
- **Payment** [p. 275]: RESERVED/AUTHORIZED → CAPTURE_PENDING → CAPTURED, with UNKNOWN explicit.
- **Refund** [p. 275]: REFUND_AUTHORIZED → PENDING → CONFIRMED.
- **Capacity** [p. 116]: AVAILABLE → HELD → FUNDING_PENDING → ISSUED.
- **Workflow** [p. 431]: DRAFT/OBSERVED → ELIGIBLE/RESERVED → DISPATCHED/UNKNOWN → CONFIRMED/SETTLED.
- **Dispute**: the stages in section 5.
- **Stay fulfilment [my proposal]**: ACCESS_PENDING → ACCESS_RELEASED → CHECKED_IN → CHECKED_OUT → COMPLETION_NOTICED → COMPLETE.
- **Deposit [my proposal]**: HELD → RELEASED, or SPLIT{released, PROVISIONAL_HOLD → disposition}.

## 10. Brief terms in the spec

| Term | Found? |
|---|---|
| KNC | Yes, "Knowledge Commons Unit (KNC)" [p. 25]; optional, and P1 needs none [p. 35], [p. 357] |
| D-183 / Decision #183 | No; the register is DEC-01 to DEC-182 [p. 14], [p. 500] |
| VOUCH-HOLD/1.1 | No; found VOUCH-2.0, VOUCH-CLEAR/1.0, -COMMONS/1.0, -CONTINUITY/1.0, -SYSTEMIC/1.0 |
| OmniRoot | Yes, as "Colored OmniRoot", a SPINE compartment commitment [p. 242]; field `omniroot` [p. 464] |
| ActivePolicyEpoch | Not as an identifier; "active policy epoch" [p. 76], `policy_epoch` [p. 443] |
| Border bond | Yes, glossary "Border bond / responsibility scope" [p. 591] |
| DraftIntent, Adjudicator, term_cid | Yes [p. 366], [p. 85], [p. 369] |
| Active-State Bundle | Yes, as "Active-state bundle" [p. 593] |
| watchtower | Not found |

## CONFLICTS (brief versus spec)

1. **2% destination.** The spec's 70/28/2 sends 2% to audit/clearing [p. 143], [p. 332]. A Commons reserve needs a separately accepted tariff ("Commons 70/28/1/1") [p. 135]. The spec's 60/40 is assigned versus unresolved suspense [p. 332], not a contributor split. Both brief splits must therefore be explicit accepted terms.
2. **"Consult or execute."** This is not spec vocabulary; use `consume` / `remote process` [p. 107].
3. **Envelope set.** There is no unified four-family envelope. DISPUTE is an optional profile over a COMMERCE-owned case [p. 357].
4. **term_cid alone.** Quote, acceptance and grant digests must also be kept [p. 369].
5. **Automatic slashing.** Forfeiture needs a reviewed finding and an authorized disposition [p. 278], [p. 359].
6. **Smart-lock code.** A static code cannot claim person-bound access or revocation [p. 279].
7. **OmniRoot.** It is a SPINE checkpoint commitment, not a ledger-event Merkle root [p. 464].
8. **Signature suite.** The PQ sketch pairs SLH-DSA and ML-DSA conjunctively [p. 443]; the brief uses SLH-DSA only.
9. **KNC.** It is optional, and examples "do not … create exchange value" [p. 357].

## UNVERIFIED

- The Constitution itself: only the field guide's summary of p. 3 was read.
- Versions for WWAP-PRICE and WWAP-WEIGH.
- Figures (pp. 100, 124 state diagrams) are images that PDFKit did not extract.
- Appendix Q.2-Q.3 (pp. 511-512), the ROUTE chapter (pp. 247-254) and the BORDER/PER chapters were not read in full.
- Site pages not read: /act/, /learn/, /toll/, /paper/, /attribution/.
- "Not found" results rest on a full-text search of extracted text only.

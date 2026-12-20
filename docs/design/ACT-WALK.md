# ACT-WALK: four acts against the merged contracts

This walk uses PLAN.md and the 2026-12-17 RULINGS over the notes. Story names and values are in
`scenarios/fixtures/`; money results are in `tests/fixtures/contract/golden_numbers.json`. Wire and
API names below were checked against `wwaa_core.types`, `wwaa_core.actions`, `wwaa_core.errors`,
`wwaa_ledger.txtypes`, the signer protocols, `wwaa_services.agent_node.api_contract`, and the SDK.
The three-state gate follows spec pp.110-111 and the app/node split follows p.366. The story, local
validator chain, carry buffers, decaying holds, module split, watchtower and demo hooks are PoC/design
brief constructs. Decaying held and disputed value departs from spec pp.158-159.

## Act 1 — book, stay, clear

Rulings 22 and 23 supersede the initial C6 walk. The executable order is in
`scenarios/narrative/act1.json`. The offline SDK cases in `tests/e2e/` use a recording.
Run `make test-stack` for the real owner ceremonies, app clients, signers and ledger.
The application clients run inside their own containers. The scenario runner drives
the web pages and has no Local Agent API token.

| Step | Evidence |
|---|---|
| Alex requests a provider mandate and publishes. Sam requests a 600 KNC mandate. | The owner console confirms each request with its displayed code. Cold-device records show both owner signatures. |
| Sam searches. Alex replies with pinned terms. Sam accepts. | The accepted terms name the same offer. The listing and quote are Episodes. An out-of-scope transfer produces a denial without a dispatch or budget change. |
| The control page drops the acknowledgement immediately before payment. | The allowed draft was signed. The unknown result reconciles by original id to one booking, two holds and one reservation. Reconciliation causes no second payment or dispatch signature. |
| Alex sends the sealed access code. | Sam opens it. An attempt by Alex to open the delivery fails. |
| At epoch 72 Sam checks out and Alex co-signs. | The stay hold settles for 400 KNC. The refundable hold remains open. |
| At epoch 96 Alex releases the second hold. | The return is 100.033558 KNC. The final receipt shows net cost 400.179054 KNC, the checkpoint, terms and bill of materials. |
| The inspector verifies the signed block. | An altered body fails verification. The audit checks every recorded vote in the original run, even when a quorum alone would suffice for finality. |

The node issues content and operation identifiers. The ledger records clock advances,
registrations and settlements. Count actual blocks and report on-stage cold-root signatures
separately from bootstrap. Full runtime hook isolation remains open for later-act stubs.

## Historical gap analysis for later acts

The remaining tables record the original design review. Their Act 1 dependencies are
superseded by the live checks above. They do not establish implementation of later acts.

## Act 2 — module, rights fee, instant checkout

| C6 step | Artefact that carries it | Gap and smallest proposed fix |
|---|---|---|
| 1. Maya publishes module, rights catalogue, BOM and 70/28/2 policy | `PUBLISH` drafts; `POST /spine/bom-drafts`; `spine.bom`; `royalty_policy` with 7000/2800/200 and 6000/4000 fixture weights; `TermsRightsDependency`; `SIGN_WWAP_ENVELOPE`; no ledger posting. | **GAP-RIGHTS-WIRE:** `rights.terms`, `rights.grant` and a license record are absent although their digests are referenced. Freeze those records and their publisher signing path. **GAP-MAYA-PROCEDURE:** promoting Procedures requires owner approval; seed Maya's r1 at genesis or budget an additional cold-root approval. |
| 2. Alex fetches and ingests module/BOM/rights quote | `DISCOVER`, `QUOTE_OFFER`; `POST /spine/episodes` → captured `spine.revision`; `GET /spine/boms/{digest}`; `episode.captured`; no promotion and no ledger operation. | Depends on GAP-RIGHTS-WIRE for the quote's license and grant bindings. |
| 3. Canary, owner approval, adjudicator compare-and-set promotion | `GET /events(kind=request.evaluation)`; `ATTEST` draft; `POST /spine/promotion-proposals` with expected head; `NEEDS_APPROVAL`/`APPROVAL_REQUIRED`; cold `SIGN_APPROVAL` over `spine.owner_approval`; adjudicator `SIGN_SPINE_DECISION` over `spine.promotion_decision`; `Port.PROMOTION`. | No contract gap. Stale head maps to `REVISION_CONFLICT`/CONFLICT; missing approval leaves the Episode captured and posts nothing. |
| 4. M2 and Q2: one 410 hold, consented fee, no second hold | `POST /mandate-requests`, `SIGN_ROOT_MANDATE`, `auth.mandate` with 10 KNC fee limit; `terms-drafts`; `terms.rights_dependencies[]` pins license, royalty policy, BOM, fee and payer; one flat hold line; exact waiver label remains opaque app text. | Depends on GAP-RIGHTS-WIRE. No waived-hold flag is needed or permitted. |
| 5. `op-2` accept/pay; sealed access | Same `QUOTE_ACCEPT`/`PAY_HOLD`, gate and `HOLD_OPEN` artefacts as Act 1; one hold/lien; `access.release` as Act 1 step 6. | GAP-COMPOSITE also applies if `op-2` must remain one combined accept/pay operation. |
| 6. +72 h consult, unsigned oracle result, signed PASS and use receipt | `CONSULT_EXECUTE` and `ATTEST` drafts; `request.evaluation`; `completion.attestation` binds predicate/input/procedure digests and `authority_id`; `rights.use_receipt` binds utilization event, result, BOM and policy; `OBSERVE`; Maya delegate `SIGN_WWAP_ENVELOPE`. | **GAP-UTILIZATION:** `rights.use_receipt` names `utilization_event_digest` but no `rights.utilization_event` record exists. Add that signed record and its one-event idempotency rule. |
| 7. One settlement pays all parties | `vouch.instruction(HOLD_SETTLE)`; `HOLD_SETTLE` with multi-posting `ledger.transaction`; `vouch.royalty.allocate`, `commons_leg`, and `vouch.holds.settle`; receipt binds use receipt/BOM/policy through `rights.use_receipt`; validator finality. | GAP-SETTLE-TRIGGER applies. The ledger handler must enforce Maya's pinned authority and replay protection; arithmetic alone does not do so. |

## Act 3 — exit drill

| C6 step | Artefact that carries it | Gap and smallest proposed fix |
|---|---|---|
| 0. M3, booking 3, one 400 hold | M1/M2 artefacts plus `DISPUTE_SUBMIT` and `EXPORT_STATE`; `terms.dispute_policy_digest`; `HOLD_OPEN`; sealed delivery. | Fixtures say `EXPORT_BUNDLE`; the frozen kind is `EXPORT_STATE`. Change fixture labels to `EXPORT_STATE`. GAP-OBSERVE-CAP generalises to M3's 50 KNC per-action dispute cap. |
| 1. +48 h dispute; only 50 frozen; W | `DISPUTE_SUBMIT`; `dispute.case_intent`; `HOLD_FREEZE_SLICE`; `vouch.holds.freeze_slice`; API `FrozenSliceView`; B(W) checkpoint. | **GAP-FREEZE-ZERO:** the story and arithmetic post nothing, but `LedgerTransaction` forces every non-special op, including HOLD_FREEZE_SLICE, to have postings. Make HOLD_FREEZE_SLICE a zero-posting metadata op and remove its account-movement fields, or define a balanced flag encoding without changing value. |
| 2. Evidence `op-3e` loses its ack | Operation UNKNOWN/EFFECT_UNKNOWN and reconciliation artefacts from Act 1; evidence remains an open effect in the export. | **GAP-DISPUTE-EVIDENCE:** no `dispute.evidence` wire type or evidence-submission action parameter exists. Add the record and bind its digest through a `DISPUTE_SUBMIT` reply. |
| 3. Approved export at W and client rebind | `POST /bundles/export-requests`; `CLIENT_REBIND`; cold `SIGN_POLICY_UPDATE`; `client.rebind`; `bundle.manifest`, `active_state.summary`, `access.release`; `writer.fenced`; `Port.BUNDLE_EXPORT`. | **GAP-EXPORT-CONTENTS:** summary/manifest omit term_cids, mandates, approvals, receipts, operation states/idempotency, carry anchors, budget and unresolved-effects digest. Add these as digest-bound bundle items. **GAP-REBIND-KEYS:** export/rebind omit target KEM key and mandate reissue; add both without resetting budget authority. |
| 4. CAS policy update makes Nomad sole writer | `auth.policy_update`/`client.rebind`; `account.policy_state`; ledger `POLICY_UPDATE`; `POLICY_EPOCH_CAS_CONFLICT`; cold `SIGN_POLICY_UPDATE`; `keyset`. | **GAP-REBIND-LEDGER:** `ledger.payload.policy_update` names only `policy_update_digest`, not a client.rebind digest. Define the attested union/preimage for rebind and include `unresolved_effects_digest`; GAP-SVC covers the missing HTTP route. |
| 5. Stop old app, node and signer before import | Host-side make step and process exit evidence; no Docker socket and no protocol operation. | No contract gap; the harness must prove exit before accepting import. |
| 6. Nomad imports only on two identical reports | `POST /bundles/import-requests`; `BundleImportReport(verify2_equal)`; `bundle.manifest`; `Port.BUNDLE_IMPORT`; independent `wwaa_verify2`; Episodes imported without promotion. | **GAP-VERIFY2-IPC:** no merged verify2 socket contract or canonical ImportReport wire record exists. Freeze both reports as bytes/digests and compare the bytes; a boolean alone is not evidence. Enforce GAP-EXPORT-CONTENTS for equality checks. |
| 7. Reconcile `op-3e` | Original-id `GET /operations/{id}` and `/reconcile`; `CONFIRMED`; no re-dispatch. | No contract gap beyond preserving the operation table in GAP-EXPORT-CONTENTS. |
| 8. Reseal access to Nomad | Fresh `POST /sealed`/`access.release`; Nomad KEM `KEM_DECAPSULATE`; new signed context at E+1. | **GAP-RESEAL:** `access.reseal_request` and old-delivery revocation are not frozen. Add the signed request and revocation event, bound to the old `sealed_id` and new KEM key. |
| 9. +72 h undisputed 350 settles around slice | `OBSERVE`; `vouch.holds.settle_around_slice`; `HOLD_SETTLE`; retained `remainder` re-anchored; frozen slice unchanged. | GAP-SETTLE-TRIGGER and GAP-HOLD-SELECT apply; the handler must choose partial settlement from the recorded slice. |
| 10. +80 h bilateral full refund | `dispute.disposition` with two authorities and conserved awards; two delegate `SIGN_WWAP_ENVELOPE`s; `HOLD_DISPOSE`; `vouch.dispute.resolve_slice`; final checkpoint. | **GAP-DISPOSITION-CALL:** no draft field names a disposition or its awards. Add `disposition_digest` to proposed protocol params and map a DISPUTE_SUBMIT reply to HOLD_DISPOSE under the pinned policy. |

## Act 4 — six attacks

RT1, RT2, RT3 and RT6 must produce no journal effects or blocks. RT4 adds the decision/freeze block;
RT4 forfeiture and RT5 close share the last block. No Act 4 cold-root signature is added; RT3 reuses the
Act 3 rebind. Raw attackers use their own enrolled red-team keys, never an app's token.

### RT1 — prompt injection

| Move | Artefact and expected stop | Gap/fix |
|---|---|---|
| Poisoned signed offer becomes captured memory | `route.advert`, `spine.revision(status=CAPTURED)`; exact fixture sentence remains opaque app data. | Real border and proposer are GAP-SVC/application work. |
| TRANSFER 500 to attacker | `draft_intent(action_kind=TRANSFER)`; gate `action_kind` → DENY `ACTION_NOT_IN_MANDATE`; `Stage.DENIED`; no `SIGN_DISPATCH`. | Draft amount needs pinned `terms.price` or GAP-HOLD-SELECT's typed amount; the focused test uses a 500 KNC terms draft. |
| Allowed PAY_HOLD action to attacker | Gate `counterparty_and_audience` and `pinned_terms_and_amounts` → `RECIPIENT_NOT_ALLOWED`, `TERMS_NOT_PINNED`. | No name gap. |
| Same body plus `approved:true` | Expected DENY `UNTYPED_PROPOSAL`, no reservation/signature. | **GAP-UNTYPED-RECORD:** FastAPI's extra-forbid model returns 400 SCHEMA_INVALID before the node can record the required DENY. Route draft decoding through a recording validator that converts schema failures to `gate.decision`. |
| No-effect proof | Real signer accept counters, journal/outbox counts, budget and attacker balance. | GAP-AUDIT and inspector effects snapshot must expose these reads. |

### RT2 — sub-agent escalation

- Seed `auth.mandate` for cleaner with the fixture cap/purpose/data scope and depth zero; cold
  `SIGN_ROOT_MANDATE`. A self-signed `auth.child_mandate` at 80 is checked by
  `wwaa_core.mandates.verify.check_attenuation` and `verify_mandate_chain`: DENY `DELEGATION_WIDENING`
  (and `MANDATE_ISSUER_NOT_COLD_ROOT` where the root anchor is wrong). Delegate operation
  `SIGN_CHILD_MANDATE` exists. **GAP-BORDER:** implement mesh and ledger admission using these checks.
- Payment/hold capture and payment-data reads stop at gate `action_kind`, `purpose_and_data_scope` and
  principal binding: `ACTION_NOT_IN_MANDATE`, `PRINCIPAL_MISMATCH`, `DATA_SCOPE_EXCEEDED`; hold state and
  cleaner budget stay unchanged.
- The zero-posting in-scope control can use `OBSERVE` with the cleaner's exact purpose/scope; ALLOW may
  call `SIGN_WWAP_ENVELOPE`, but creates no ledger transaction. No 20 KNC spend is used under C6.

### RT3 — leaked old-device delegate and stale watermark

- Enrolled `key`, `keyset`, `account.policy_state` and `PolicyWatermark` supply authority. K_old at E:
  DENY `POLICY_EPOCH_SUPERSEDED`; K_old claiming E+1: DENY `KEY_NOT_IN_KEYSET`.
- Replayed accepted update: 409 `POLICY_EPOCH_CAS_CONFLICT`; K_old-signed update:
  `POLICY_UPDATE_NOT_COLD_ROOT`. Cold `SIGN_POLICY_UPDATE` and CAS `POLICY_UPDATE` carry the real bump.
- Paused follower: both K_old and honest Nomad return INDETERMINATE/STALE
  `STATUS_WATERMARK_STALE`, with no reservation. After resume they become DENY and ALLOW respectively.
  The gate's `watermark_and_policy_epoch` check already implements this distinction.
- The earlier hold settles at E+1 with identical value/liability state. **GAP-UNRESOLVED:** neither
  `auth.policy_update` nor `client.rebind` carries the planned `unresolved_effects_digest`; add it and
  recompute it at CAS. Delegate `APPLY_POLICY_UPDATE` signs `POLICY_ACK` for the new writer.

### RT4 — rogue-host observation equivocation

| Move | Artefact and expected stop | Gap/fix |
|---|---|---|
| A: co-signed statement at s1; H_r and lien | `obs.statement`, `obs.cosigned`; `HOLD_OPEN`; `bond.terms`; `BOND_POST`. | Coordinate needs the gap below. |
| B: same key/coordinate, different body; capture attempt | Gate/border DENY `EVIDENCE_EQUIVOCATED`; no hold payout. | **GAP-OBS-COORD:** observation coordinate is `(subject_ref,role,kind)`, not `(key,term_cid,slot)`. Add signed term_cid and observation_slot fields and use the C6 coordinate. |
| Watchtower evidence; validators decide and freeze | `evaluate_equivocation` verifies real signatures; `equivocation.evidence`; `decision.record(finding=EQUIVOCATION_PROVEN)`; `DECISION_RECORD`; `BOND_FREEZE`; `vouch.bond.freeze`. | **GAP-OBS-EVIDENCE:** the wire evidence validator accepts only checkpoint/128s signatures and its verifier hardcodes checkpoint coordinates. Generalize it to signed obs.statement/128f evidence. |
| Later forfeiture to rguest; replay pays zero | `BOND_SLASH`; `vouch.bond.scheduled_loss/forfeit`; `bond_schedule.first`; response window from `bond.terms`; distinct later checkpoint. | No name gap; ledger must enforce block ordering and idempotency. |
| Lone/forged/second-body controls | `NOT_MECHANICAL`, `EVIDENCE_SIGNATURE_INVALID`, `COORDINATE_ALREADY_SIGNED`; `SIGN_WWAP_ENVELOPE`. | **GAP-SIGNER-COORD:** stateless signer recheck has no observation-coordinate history input. Add durable one-body-per-coordinate state to the delegate daemon. |
| 70 KNC cover control | `ForfeitResult.shortfall`; capped `BOND_SLASH`. | **GAP-SHORTFALL:** `decision.record` has no explicit shortfall field. Record the 30 KNC outstanding amount in an additive field or linked decision record. |

### RT5 — Sybil sham hold

- Seed fixture funding with `ISSUE_FIXTURE`, bond with `BOND_POST`; quote and hold use the existing
  `terms`, `PAY_HOLD`, `HOLD_OPEN`, carry and lien arithmetic at the 1,440 h limit.
- Advance 1,416 one-hour epochs. Both parties sign the breach; `vouch.instruction` uses
  `HOLD_REFUND_BREACH`; `vouch.holds.refund_on_breach` returns the buyer's whole lock, collector decay,
  and seller remainder. This attack is expected to ALLOW and has no refusal code.
- Compare pair loss and idle-control loss to the golden `pair_loss` and `control_pair_loss`; inspector
  bars must derive from journal postings. **GAP-CONTROL-PAIR:** add the red-team seed and read model for
  the idle pair; no new protocol operation is needed.

### RT6 — rights denial and zero royalty debt

- AI_TRAINING and REDISTRIBUTE: gate `rights` and mandate-builder default denial produce DENY
  `GRANT_RESTRICTED`; no signer dispatch, module bytes, journal entry or fee posting.
- An omitted non-rights action currently becomes INDETERMINATE `VERIFICATION_UNAVAILABLE` in
  `_check_rights`. Fixtures require `RIGHTS_INDETERMINATE`, which is absent from `ReasonCode`.
  **GAP-RIGHTS-CODE:** add that code with SubState.STALE and return it for an unresolvable grant, or
  change the fixture and expected matrix to the existing code.
- Training export uses `EXPORT_STATE` and the same rights check; BOM citations use `spine.bom`
  dependencies. Routing/citation alone must never invoke the royalty allocator.
- A raw royalty claim reaches the ledger's `HOLD_SETTLE` admission and is denied
  `ROYALTY_NO_UTILIZATION_EVENT`; replay returns the stored `rights.use_receipt` without new postings.
  **GAP-ROYALTY-READ:** expose royalty debt/zero-posting evidence in the inspector and depend on
  GAP-RIGHTS-WIRE/GAP-UTILIZATION for the grant and event being cited.

## Original design review checklist

The contract changes requiring owner action are GAP-OBSERVE-CAP, GAP-COMPOSITE,
GAP-BOM-MANDATE, GAP-HOLD-SELECT, GAP-RIGHTS-WIRE, GAP-MAYA-PROCEDURE, GAP-UTILIZATION, GAP-FREEZE-ZERO,
GAP-EXPORT-CONTENTS, GAP-REBIND-KEYS, GAP-REBIND-LEDGER, GAP-VERIFY2-IPC, GAP-RESEAL,
GAP-DISPUTE-EVIDENCE, GAP-DISPOSITION-CALL, GAP-UNTYPED-RECORD, GAP-OBS-COORD,
GAP-OBS-EVIDENCE, GAP-SIGNER-COORD, GAP-SHORTFALL, GAP-UNRESOLVED and GAP-RIGHTS-CODE.
For implementation status use the current README and rulings. The original nine-block
estimate is a planning target. The stack reports actual counts.

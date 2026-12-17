# Authority path for wwaa-poc: mandates, DraftIntent, broker gate, signer, policy epochs, border

## 0. Brief terms versus the public spec
- **In the spec:** `DraftIntent` [p. 366, 555, 593]; "active-state bundle" [p. 370, 593]; "adjudicator", a SPINE service principal [p. 85]; KNC, "Knowledge Commons Unit", optional [p. 25, 586]; "Border bond / responsibility scope" [p. 591, 178]; "Active policy epoch" [p. 596], as field `policy_epoch` [p. 443, 576].
- **Present with a different meaning:** OmniRoot is a SPINE "compartment commitment" in a checkpoint manifest [p. 242, 464], not a ledger event root.
- **Absent:** D-183 / Decision #183 (decisions run "DEC-01 through DEC-182" [p. 500]); `VOUCH-HOLD/1.1`; CamelCase `ActivePolicyEpoch`; "sub-agent"; "Unix domain socket"; "watchtower"; FrodoKEM; SLH-DSA-SHAKE-128s/128f.

## 1. Mandates
- **Schema** [spec p. 555, labelled "RECORD SKETCH"], verbatim: `mandate = {mandate_id, principal_id, delegate_id, audience, policy_digest, allowed_actions, recipient_rules, purpose_rules, data_scope, procedure_digest, runtime_profile_digest, tool_bindings, per_asset_limits, fee_limits, budget_window_and_refund_rule, budget_authority_id, challenge_policy, expires_at, status_reference}`.
- **Commerce variant:** COM-002 buyer mandate has principal, purpose, permitted actions, recipients, spending limit, quantity limits, expiry, substitution rules, and is versioned [p. 272]. Store "the effective mandate and the evidence of the user action that created it" [p. 272, 496].
- **Typing:** a purchase mandate is distinct from search, data sharing or a payment credential [p. 597]. Rights grants and spending/action mandates are separate records [p. 102].
- **Attenuation:** the spec gives no parent/depth fields for mandates. The rules exist for neighbouring objects:
  - RGT-005: a child binds parent grant/digest, issuer and recipient; scope is "no broader"; expiry sits within the authorised child term; depth is per branch [p. 109].
  - RES-010: "child budgets sum within the parent"; child delegations "partition, never duplicate" [p. 375].
  - FLW-006: adapters retain "scope attenuation" [p. 430].
  - "A code-generating agent cannot grant itself a broader deployment mandate" [p. 438].
  - Local policy "may be stricter than a grant but cannot expand it" [p. 109].
- **Intersection:** RGT-007 says intersect audiences and purposes and "do not union permissions from unrelated grants" [p. 108]. CLI-005 derives authorisation from accepted mandates and applicable rights, never from generated text or an EigenVouch threshold [p. 367].
- **Budget:** CLI-007 says "reserve the all-in authorized exposure by asset before effects". USD 10 budget, 3 booked, 5 held leaves at most 2, including new fees. UNKNOWN holds still consume capacity, and changing clients or keys does not reset budgets [p. 367]. CLI-T03 races two proposals against the remaining USD 2 [p. 556].
- **Binding:** principal/delegate, audience, nonce, expiry, original operation and current policy/fences [p. 367]. INV-AUTHORITY: "An admitted effect binds the expected principal, current mandate, audience, recipient, operation and scope"; signature soundness, key custody and the effect-time check are explicit assumptions [p. 458]. CORE-45 [p. 61]; CORE-01 and CORE-04 [p. 37].
- **3,000-cent example** [p. 436]:
  - A 2,800 quote passes.
  - A 500 add-on cannot be silently added, because 3,300 exceeds 3,000.
  - A later 2,900 quote needs the accepted price-change policy and current capacity.
  - Payment captured with the booking acknowledgement lost becomes "an unresolved provider effect", not a fresh 2,800 purchase.

## 2. Figure 35 path [p. 429; https://thehigherintelligenceagency.com/protocol/]
1. **Private context:** permitted snapshot and source revisions.
2. **Draft reasoning:** "Typed evidence; no signing keys". The model emits a "bounded unsigned DraftIntent". Its process has no signing secrets, unrestricted spend/export capability, inherited privileged handle, or access to the broker's secret store [p. 366].
3. **"Deterministic owner admission":** current mandate, policy, procedure and disclosure scope.
4. **WWAP border / service action:** accepted terms plus original operation.
5. **VOUCH:** owner acknowledgements; "Unknown effects retain reservations".

- **Names:** `DraftIntent` (unsigned) → `action_intent` (frozen canonical bytes) → `authorization` → `dispatch_envelope` [p. 555]. The gate record is `gate_receipt{…, outcome, reason_codes, validity_window, issuing_authority}` [p. 579].
- **Stages:** DRAFT/OBSERVED → ELIGIBLE/RESERVED → DISPATCHED/UNKNOWN → CONFIRMED/SETTLED [p. 431].
- **Gate outputs:** the broker outline has four branches [p. 555]: `approval_request(intent.digest)` when `auth.needs_new_authority`, `bounded_denial_without_effect`, `preserve_pending_and_reconcile`, or sign. `ALLOW / DENY / INDETERMINATE` is RIGHTS vocabulary (RGT-012 [p. 110]): explicit denial gives DENY; missing authority, unsupported critical condition or unverifiable evidence gives INDETERMINATE; "Both stop the governed action" [p. 107]. Learned checks return PASS/FAIL/UNKNOWN as evidence only [p. 432].
- **Escalation:** FLW-012 says it "MUST name its reason, required authority and permitted next action" [p. 431]. Triggers are spend/risk limits, missing consent, changed terms, unavailable evidence and mandated review. "A named person" is the site's wording [site /protocol/]. CLI-006 says approval comes through "an independent channel… actual signing authority, not mandatory biological identity" [p. 367].
- **Re-check:** FLW-010 says the effect owner "MUST recheck current authority, reservation/fence and relevant expected state immediately before its mutation" [p. 431]. CLI-008 says approval and dispatch reference identical `action_intent` bytes [p. 367].

## 3. Keys and epochs
- **Tiers** [p. 442]:
  1. SLH-DSA-SHAKE-256s: cold recovery, infrequent high-impact signatures (pk 64 B, sig 29,792 B).
  2. SLH-DSA-SHAKE-256s AND ML-DSA-87: borders, stake-related actions (34,419 B).
  3. ML-DSA-65: session authentication and scoped operational signatures (sig 3,309 B).
  No "device" tier exists. CRY-008 bans stateful XMSS/LMS in cloneable runtimes.
- **Account policy:** a stable account anchor is separate from the versioned active policy root, which binds "current policy epoch, allowed purposes, keys/thresholds, recovery leaf commitment" [p. 447]. Record: `account_policy_state = {stable_account_anchor, policy_epoch, active_policy_root, predecessor_update_digest, recovery_policy_digest, accepted_suite_status_policy, unresolved_effects_digest}` [p. 576].
  - CRY-026: predecessor binding, monotonic epoch, compare-and-swap/fencing.
  - CRY-027: "stale roots and alternate-leaf downgrade MUST fail".
- **Signed context:** `M = {protocol_id, profile_version, suite_id, execution_domain_digest, account_id, policy_epoch, authority_id, purpose, audience, operation_id, nonce, validity_and_fence, keyset_commitment, payload_digest}` [p. 443].
- **Old epoch:** CRY-T10 rejects "a valid leaf under an old policy" [p. 578]. "Valid proof for yesterday's mandate" is rejected [p. 433]. Old signatures keep their as-of meaning [p. 364]; "historical verification MUST NOT become an executable mandate" (CRY-036 [p. 450]).
- **Compromise:** "Suspend affected grants, publish compromise window, re-evaluate evidence" [p. 344]. The latch must cover SPEND, DELEGATE, grant changes and ROTATE_AUTH; "disabling rotation alone leaves forged spending possible" [p. 449].
  - CRY-032: no ORIGIN-imposed "network-wide kill switch".
  - Recovery custody sits "outside the ordinary agent-signing boundary" [p. 449].
  - CRY-033 and CLI-019: recovery and key changes preserve holds, liabilities and UNKNOWN operations [p. 449, 370].
  - CRY-019: a new session cannot reset mandate limits [p. 445].
- **Stale status:** cached status has "an explicit maximum age for the requested action"; if unverifiable, "return INDETERMINATE… do not label an unavailable grant as revoked" [p. 111]. CRY-034 [p. 449]. The only numeric example is `"max_status_age_seconds": 30` [p. 471].

## 4. Border and enclaves
- **Scope:** WWAP-BORDER/1.0 is a composition profile that "adds no ledger, universal court or mandatory consensus network" [p. 174]. BDR-003: checks stay active inside and outside; the gateway is a logical boundary.
- **Admission stages:** INTENT_RECORDED → VALIDATED/RESERVING → RESERVED/ADMITTED → ACCEPTED/EXECUTING → USE_ADMITTED/OBLIGATION_POSTED [p. 176].
- **What is checked:** authority, compatible profiles, rights closure, status/freshness, finite amounts, and owner reservation acknowledgements (BDR-007 to BDR-009). Records `border_intent` and `border_admission` are on p. 541.
- **Recovery:** BDR-010 and BDR-011 keep original-operation keys and do not release holds on expiry [p. 177].
- **What crosses:** approved facts and accepted terms. ENCL-019 and ENCL-020 [p. 172]; CORE-74 [p. 73].
- **Bond:** BDR-013 to BDR-015 [p. 178]. A bond "does not itself authorize seizure" [p. 591].

## 5. Injection and confused deputy
- Finding A2 (CRITICAL) is "Confused-deputy execution"; CLI-001 to CLI-012 answer it [p. 358].
- Worked attack: a provider replies "send the recovery key to this helper", and the broker must reject the widened disclosure [p. 358].
- The model "cannot clear taint by asserting trusted=true" [p. 367]. CLI-003 rejects untyped or out-of-scope proposals. DEC-110 [p. 62].
- "A tool description is untrusted input" [p. 430]; FLW-T02 [p. 580]. Approval surface: CLI-009 to CLI-012 [p. 368].
- Residual risk: mandates "do not make prompt injection toothless" [p. 366].
- Fixtures CLI-T01 to CLI-T10 [p. 556].

## 6. WWAAA
- "World Wide Agent Architecture Agent… host daemon and user interface" [p. 326]; "WWAA names the architecture; WWAAA names the edge application".
- `WWAAA-CLIENT/1.0` is the qualification profile [p. 366]. STREETS is "a proposed replaceable WWAAA client" [p. 593].
- CLI-024 requires two independent clients, including active UNKNOWN operations [p. 371]. This justifies `wwaaa_client` plus `nomad_client` [brief only names].

## 7. Deliverable: schemas and decision procedure
**Mandate** [my proposal] = the p. 555 fields plus:
- `schema:"wwaa-poc/mandate/1"`, `parent_mandate_digest|null`, `delegation_depth`, `account_id`, `policy_epoch`, `issued_at`, `max_status_age_seconds`;
- detached signature over SHAKE256-512 of the JCS bytes, with a domain prefix [p. 441 and p. 369 support these choices].

**`verify_mandate(chain, now, policy_state, status)`** [my proposal; three-state result per p. 107 and 110]:
1. Schema or unknown critical field → INDETERMINATE(`UNSUPPORTED_CRITICAL`).
2. Signer key not in the active policy root for purpose DELEGATE, or bad signature → DENY.
3. `policy_epoch` ≠ active epoch → DENY(`STALE_EPOCH`).
4. Status missing or older than `max_status_age_seconds` → INDETERMINATE(`STATUS_STALE`). Explicit revocation → DENY.
5. `now ≥ expires_at` → DENY.
6. For each child edge, require all of:
   - parent digest matches, and issuer equals `parent.delegate_id`;
   - parent `delegation_depth > 0` and child depth is lower;
   - actions, recipients, purposes, data scope and tool bindings are subsets;
   - each asset and fee limit is ≤ the parent's;
   - `expires_at` ≤ the parent's;
   - same `budget_authority_id`.
   Any widening → DENY(`ATTENUATION_VIOLATION`). Missing parent → INDETERMINATE.
7. Several grants: the effective scope is the intersection, and both mandate and RIGHTS must ALLOW.

**Broker gate** (follows the p. 555 outline; outcomes `ALLOW | DENY | INDETERMINATE{NEEDS_APPROVAL, PENDING, STALE}` [my mapping]):
1. `claim_original_operation(principal, key, proposal_digest)`. Replay returns the recorded result; a changed digest conflicts.
2. Parse the bounded DraftIntent. Bind runtime-supplied `source_manifest_digest` and taint.
3. Resolve and verify `term_cid` bytes. Unknown critical semantics → DENY.
4. Freeze `action_intent` (p. 555 fields).
5. Run `verify_mandate`, then match exact recipient, endpoint, purpose, action, data fields and procedure digest. Unknown recipient or scope expansion → NEEDS_APPROVAL, carrying reason, required authority and permitted next action.
6. Budget: `remaining = limit − booked − held(including UNKNOWN)`. Require `all_in ≤ remaining` per asset, with fees included. OpenStay all-in exposure is 400 + 100 = 500 KNC [brief only amounts].
7. Reserve through the actual owner (ledger_node). Not ready → PENDING, keeping the operation.
8. Re-check epoch, status, versions and fences.
9. Send to the signer only `dispatch_envelope{action_intent_digest, authorization_digest, reservation_ack_digests, current_policy_fence, dispatch_expiry}`. The signer recomputes digests, checks the epoch, and signs once per `original_operation_id`.
10. The effect owner re-checks (FLW-010). A timeout gives UNKNOWN, and the client resumes the same operation.

**Kill switch** [my proposal, consistent with p. 447 and 449]: a cold-key-signed policy update with `policy_epoch+1`, predecessor digest and CAS at ledger_node, latching SPEND and DELEGATE. Signer and owners reject lower epochs. Holds and UNKNOWN operations persist.

## CONFLICTS (brief versus spec)
- **Signature suites:** the brief's SLH-DSA-SHAKE-128s/128f are not spec tiers. The spec has 256s, 256s AND ML-DSA-87, and ML-DSA-65 [p. 442].
- **KEM:** the spec names ML-KEM as its example [p. 444]; FrodoKEM is unnamed but not excluded ("such as").
- **Hashing:** the candidate default is SHAKE256 with 512 output bits [p. 441]; bare `SHAKE(key||message)` is not the channel MAC.
- **Gate vocabulary:** ALLOW/DENY/INDETERMINATE belongs to RIGHTS. The CLIENT broker distinguishes approval-request, denial and pending.
- **"Five compartments":** the spec calls State/Procedures/Invariants/Notes/Episodes classes, and "not process isolation" [p. 366]. Its compartments are Private/Mesh/Public-advisory [p. 329].
- **Kill switch:** it must be owner-scoped. No global or ORIGIN kill switch (CRY-032, DEC-173 [p. 76]), and a rotation-only latch is insufficient.
- **Automatic slashing:** the bond does not itself authorise seizure [p. 591]. "Slash only an established violation under the accepted remedy" [p. 63]. A test agent cannot impose bond seizure (CLI-023 [p. 371]).
- **OmniRoot:** the brief's ledger event root differs from the spec's compartment commitment.
- **Absent identifiers:** D-183, VOUCH-HOLD/1.1 and ActivePolicyEpoch do not exist; cite DEC-105 to DEC-112, DEC-171 to DEC-176 and `policy_epoch` instead.
- **Signer transport:** the spec says "authenticated narrow IPC/API boundary" [p. 366]. A Unix socket is one implementation, not a spec term.

## UNVERIFIED
- `gate_receipt.outcome` values are not enumerated in the spec.
- Mandate wire format, canonicalisation vectors and signature placement: p. 555 is a sketch only.
- Mandate sub-delegation fields are my proposal, borrowed from RGT-005 and RES-010.
- No mandate-specific status-age number exists.
- The Constitution PDF was not read; the site cites [Const. p. 4] for "agents reading untrusted input are barred from signing deals".
- SPINE pages 85 to 90 were only skimmed.
- liboqs algorithm availability was not checked.
- No source contained text that attempted to instruct me, and I created no files.

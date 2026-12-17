# Independent review 1: the trust path

Date: 2026-12-17. Scope: the gate and mandate verification (`protocol/wwaa_core/broker/`,
`protocol/wwaa_core/mandates/`), the isolated signer, cold device and owner console
(`protocol/wwaa_services/isolated_signer/`, `cold_device/`, `owner_console/`), the envelope
library and border checks (`protocol/wwaa_core/wwap/`), and the memory store, bill of
materials and genesis (`protocol/wwaa_core/spine/`, `spine_bom/`,
`protocol/wwaa_services/bootstrap/`).

Method: four read-only reviewers, one per part. Each finding was then given to a second
reviewer whose task was to refute it by reading the code. No tests were run by the reviewers.
Verdicts: CONFIRMED (the path was followed and the wrong outcome occurs), PLAUSIBLE (the defect
is in the code; reachability was not established). 31 findings were verified; 1 were refuted
and are listed at the end; 30 are kept below.

Every package reviewed here had passed its own tests with real signatures when it was merged.
The two critical findings and several of the high ones sit between packages: each side's tests
pass, and the property the plan claims (what the gate decided is exactly what the signer signs;
the owner signs what the approval card showed) does not hold end to end. The rules that follow
are ruling 14 in `docs/design/RULINGS.md`; the fixes and their regression tests are tracked
against the finding numbers below.

| # | Severity | Verdict | Where | Finding |
|---|---|---|---|---|
| 1 | critical | CONFIRMED | `protocol/wwaa_services/owner_console/service.py:512` | Owner console signs a re-fetched card: the payload can be swapped after the approval code is verified |
| 2 | critical | CONFIRMED | `protocol/wwaa_core/wwap/envelope.py:307` | Border admits only purpose WWAP_ENVELOPE, so every ledger effect is signed through the signer operation that has no mandate re-check; the gate's DISPATCH signature is accepted nowhere |
| 3 | high | CONFIRMED | `protocol/wwaa_services/isolated_signer/daemon/server.py:709` | Isolated signer signs SIGN_DISPATCH with no mandate evidence; limits and clock are caller-asserted and not tied to the signed envelope |
| 4 | high | CONFIRMED | `protocol/wwaa_services/owner_console/cards.py:714` | Approval card for promotion and digest-only action approvals is built from the node's unverified summary, not from the signed bytes |
| 5 | high | CONFIRMED | `protocol/wwaa_services/owner_console/service.py:367` | Console accepts an approval request from any directory node and trusts the body's account_id and node_id |
| 6 | high | CONFIRMED | `protocol/wwaa_services/isolated_signer/__main__.py:104` | Deployed isolated signers start without a cold-root pin; the root-issuer check is skipped and policy updates can never be applied |
| 7 | high | CONFIRMED | `protocol/wwaa_core/wwap/operation.py:210` | reconcile() turns UNKNOWN into CONFIRMED on any non-None lookup answer (rejected, not final, unsigned, even {}), and the table has no rejection edge after dispatch |
| 8 | high | CONFIRMED | `protocol/wwaa_services/ledger_node/sequencer/service.py:829` | The ledger keys operations by the unsigned wrapper operation_id, never compares it with the signed ctx.operation_id, and stores REJECTED for unverifiable envelopes under it |
| 9 | high | CONFIRMED | `protocol/wwaa_core/broker/gate.py:480` | recipient_rules bound only a label in the draft; the payee fixed by the pinned terms is never checked |
| 10 | medium | CONFIRMED | `protocol/wwaa_services/isolated_signer/daemon/server.py:860` | Signer signs a Procedures promotion decision with no cold-root approval when the optional signature field is omitted |
| 11 | medium | CONFIRMED | `protocol/wwaa_services/owner_console/service.py:658` | Console outcome log has no line when the cold device signed but ledger submission or node delivery raised |
| 12 | medium | PLAUSIBLE | `protocol/wwaa_core/spine/store.py:756` | Store.from_export admits promoted State/Procedures/Invariants revisions and heads with no adjudicator decision or owner approval |
| 13 | medium | CONFIRMED | `protocol/wwaa_core/spine/_crypto.py:97` | Store cannot accept any owner approval the owner console actually signs (authority_id and operation_id bound to different values) |
| 14 | medium | CONFIRMED | `protocol/wwaa_core/spine/store.py:429` | A promotion request with a stale or wrong expected head can be neither promoted nor rejected, and its Episode can never be requested again |
| 15 | medium | CONFIRMED | `protocol/wwaa_core/spine/_crypto.py:101` | Approval and decision validity are compared with the memory stream position, not the ledger epoch the signers use |
| 16 | medium | PLAUSIBLE | `protocol/wwaa_core/spine/store.py:740` | from_export verifies every historical decision against one snapshot, so a store whose decisions span a policy-epoch bump or rebind cannot be replayed |
| 17 | medium | CONFIRMED | `protocol/wwaa_core/wwap/cosign.py:113` | Co-signature blocks are never checked for validity window, audience or replay: the docstring assigns that to the carrier's border check, which does not look at them, and the ledger's optional parameters default to off |
| 18 | medium | PLAUSIBLE | `protocol/wwaa_core/broker/gate.py:546` | per_action_limits signed in the mandate body are never enforced by the gate nor attenuated in the chain |
| 19 | medium | CONFIRMED | `protocol/wwaa_core/broker/stateless.py:278` | Signer-side stateless recheck verifies no mandate at all when the request carries no chain |
| 20 | medium | PLAUSIBLE | `protocol/wwaa_core/mandates/verify.py:562` | Delegate key binding checks are skipped when the delegate label has no binding entry |
| 21 | medium | CONFIRMED | `protocol/wwaa_core/broker/gate.py:511` | Zero-value action kinds are charged the full pinned-terms amount against the spend cap |
| 22 | low | CONFIRMED | `protocol/wwaa_services/cold_device/daemon/server.py:573` | Cold device accepts any fresh caller-chosen approval code; the code is not bound to payload, account or action |
| 23 | low | PLAUSIBLE | `protocol/wwaa_core/spine_bom/manifest.py:179` | BOM build and verify do not check that the artifact is of the class its kind claims, or that it was ever promoted |
| 24 | low | CONFIRMED | `protocol/wwaa_core/spine/store.py:564` | verify_chain reports ok after the tail is truncated or the heads table is edited; the chain head is anchored nowhere |
| 25 | low | CONFIRMED | `protocol/wwaa_services/bootstrap/genesis.py:918` | Genesis acceptances are unkeyed digests; the plan says payees sign their acceptance at seed, and no cold root signs the genesis policy root |
| 26 | low | PLAUSIBLE | `protocol/wwaa_core/wwap/sealed_delivery.py:132` | open_sealed's staging nonce store is check-then-act: commit() discards remember()'s result, so two concurrent copies of one sealed envelope both open and both decapsulate |
| 27 | low | PLAUSIBLE | `protocol/wwaa_core/wwap/envelope.py:305` | verify_envelope never ties the keyset it trusts to the attested keyset commitment: the KEY_NOT_IN_KEYSET commitment check compares two declared strings |
| 28 | low | PLAUSIBLE | `protocol/wwaa_core/wwap/envelope.py:303` | An envelope naming a policy epoch above the snapshot's is answered DENY POLICY_EPOCH_SUPERSEDED, a final rejection decided from a snapshot that is behind |
| 29 | low | CONFIRMED | `protocol/wwaa_core/types/model.py:244` | const fields compare with ==, so JSON true satisfies wwap.envelope v = 1; v is outside the signature, giving every signed envelope a second accepted encoding with a different object digest |
| 30 | low | PLAUSIBLE | `protocol/wwaa_core/broker/gate.py:486` | New draft keys hold_id, amount, evidence_digest and disposition_digest pass validation and are ALLOWed without any check |

## 1. Owner console signs a re-fetched card: the payload can be swapped after the approval code is verified

Severity critical, CONFIRMED. `protocol/wwaa_services/owner_console/service.py:512`.

**Verifier's reasoning.** Followed the path and found no guard. app.py:304 fetches the card (fetch 2) and app.py:342-347 consumes the code against that card's canonical_payload_digest. app.py:368-371 then calls approve_request with only the digest string and the code. service.py:512 calls fetch_verified_card again; that function (service.py:413-459) has no cache, and _known_digests only remembers which node answered. cards.py:468 compares the echoed approval_request_digest only; it is never recomputed from the payload bytes, so a different self-consistent record under the same D verifies. Nothing in approve_request compares the new card's payload digest, kind or account with what the code was checked against. The signed context is built from the third card (service.py:557) and the cold device does not bind the code to a payload (cold_device/daemon/server.py:570-603). For auth.policy_update and client.rebind the console submits to the ledger itself at service.py:614 before node delivery; the sequencer accepts a rebind to any key already in the account or any genesis runtime delegate key (ledger_node/sequencer/translation.py:1650-1658). The only swap check (security.py:163, not 162) covers fetch 1 versus fetch 2. Test claim checked: FakeOwnerBackend.get_approval_request (tests/protocol/owner_console/conftest.py:362-366) returns the same stored object every time, so no test can see a swap. Severity kept: the console exists to stop exactly this party (the node) from getting a cold-root signature the owner did not see, and the result is an arbitrary cold-root-signed mandate, epoch bump or rebind.

**Shortest scenario.** 1. Node serves D as a small MANDATE_ISSUE (payload digest p1) on the page GET and on the first GET of the POST; the owner types the code; app.py:342 consumes it against p1. 2. On the next GET for D, milliseconds later (service.py:512), the node returns kind CLIENT_REBIND with a canonical client.rebind for the same account naming another genesis runtime's delegate key, with D echoed. 3. verify_and_build_card passes; the cold device signs the rebind with the code issued for p1; service.py:614 submits it and the ledger applies it. If the node guesses the fetch order wrong the code is not consumed (security.py:162-163 returns before consuming), so it can retry.

**Smallest fix.** In post_approve_decision pass the card already verified at app.py:304 into OwnerConsoleService.approve_request and remove the re-fetch at service.py:512 (or keep the re-fetch and refuse unless its canonical_payload_digest, kind, account_id and node_id equal the card the code was consumed for).

## 2. Border admits only purpose WWAP_ENVELOPE, so every ledger effect is signed through the signer operation that has no mandate re-check; the gate's DISPATCH signature is accepted nowhere

Severity critical, CONFIRMED. `protocol/wwaa_core/wwap/envelope.py:307`.

**Verifier's reasoning.** Every quoted line is as reported, and I found no guard. The reviewer's caveat that the agent node is not built is out of date: it now exists and makes this the normal flow, which is why I raise the severity from high.

- **Border:** `envelope.py:307-308` denies any purpose other than WWAP_ENVELOPE. No code in `protocol/` verifies a DISPATCH-purpose signature on a receiving side; the only other references are `broker/stateless.py:60` and `gate.py`.
- **Signer:** `daemon/server.py:708` runs `run_recheck_hook` only for SIGN_DISPATCH and SIGN_CHILD_MANDATE. `daemon/_pending_contract.py:119` lets SIGN_WWAP_ENVELOPE carry any registered record type, and line 89 does not even allow a `recheck_context` field on that operation, so mandate evidence cannot be supplied.
- **Node:** `agent_node/runtime/gate_runner.py:590-614` discards the gate's `signed_context_bytes` after ALLOW. It builds the payload afterwards in `_build_outbound_envelope` (941-1114), prepares a new context with the default purpose WWAP_ENVELOPE, a different audience (the ledger issuer for PAY_HOLD) and the payload digest of the node-built record, then calls `signer.sign_wwap_envelope`.
- **No caller of the re-checked path:** `sign_dispatch` is never called anywhere in `agent_node`. All four signing sites use `sign_wwap_envelope` (`gate_runner.py:609`, `border_intake.py:515`, `sealed.py:208`, `status.py:423`).
- **Ledger:** the `terms` branch (`translation.py:842`) checks no mandate either.

So on every ALLOW the signed bytes are not the bytes the gate checked, and the signer repeats no stateless mandate check. The docstring of `broker/stateless.py` ("called by the isolated signer before every signature") and step 3 of the plan's control flow are not provided.

With an honest node the signed terms are still the pinned terms the gate looked up by `term_cid`, so no out-of-mandate value moves. What is missing is the independent second check, which is the point of the three-process claim.

Tests do not catch it. `tests/protocol/node/test_stage4_act1_e2e.py:262-276` counts SIGN_WWAP_ENVELOPE as the Act 1 signing operation. Signer tests exercise out-of-mandate refusals only through SIGN_DISPATCH, and exercise SIGN_WWAP_ENVELOPE only with `route.interest`.

**Shortest scenario.** Normal flow, no attacker:
1. Sam's app submits a PAY_HOLD draft.
2. `gate.evaluate` returns ALLOW with `signed_context_bytes` (purpose DISPATCH, payload digest of `dispatch.envelope`).
3. `gate_runner.submit_draft` ignores those bytes, builds a `terms` envelope from the store, prepares a WWAP_ENVELOPE context with audience = ledger issuer, and sends SIGN_WWAP_ENVELOPE `{m, payload_type: 'terms', payload}`.
4. The signer checks account, suite, epoch and payload digest only, and signs.
5. The ledger's `terms` branch opens every hold line.

Misbehaving node process: it sends SIGN_WWAP_ENVELOPE for a `terms` record of any amount (or a `vouch.instruction`) with no gate decision. The signer signs, `verify_envelope` answers ALLOW, and the ledger applies it.

**Smallest fix.** Two changes are needed together.

1. In `IsolatedSignerDaemon._op_sign` (`daemon/server.py:708`), run `run_recheck_hook` for SIGN_WWAP_ENVELOPE as well, at least when `payload_type` has a ledger or value effect (`terms`, `vouch.instruction`, `access.release`). Add `recheck_context` to that operation's allowed extensions in `daemon/_pending_contract.py`.
2. In `gate_runner.submit_draft`, sign the context the gate returned. That means the gate (`gate.py:781-805`) must build the final context: purpose WWAP_ENVELOPE, the real audience, and the payload digest of the outbound record supplied in the snapshot. The node should not re-prepare it with `prepare_signed_context` after the decision.

## 3. Isolated signer signs SIGN_DISPATCH with no mandate evidence; limits and clock are caller-asserted and not tied to the signed envelope

Severity high, CONFIRMED. `protocol/wwaa_services/isolated_signer/daemon/server.py:709`.

**Verifier's reasoning.** No guard found on any layer. signer.request allows evidence.mandate_chain with min_items=0 (protocol/wwaa_core/types/signing.py:128) and recheck_context is optional (isolated_signer/daemon/_pending_contract.py:347-350). server.py:709-710 gives an empty context and mandate_chain None. In protocol/wwaa_core/broker/stateless.py the chain step is skipped at line 278, the elif at 291 is false for an empty evidence list, limits at 310 are skipped because leaf_mandate is None, and 7b is skipped because run_recheck_hook never passes policy_epoch. The hook returns [] and server.py:822-823 signs. The explicit empty-chain refusal exists only for SIGN_CHILD_MANDATE (server.py:765-791). The clock fallback to the signer's policy epoch is at server.py:722-726. With a chain, amount, fee, asset and action kind come from recheck_context (server.py:739-742); dispatch.envelope carries only digests, so nothing ties them to the signed bytes. Test claim checked: tests/protocol/signer/test_isolated_signer.py:964-965 asserts ok for a dispatch with no chain and no recheck_context under the real hook, so the behaviour is asserted rather than caught. Additional observation outside this finding's title: the node's production ALLOW path never calls SIGN_DISPATCH; agent_node/runtime/gate_runner.py:609 calls sign_wwap_envelope, and the daemon runs the re-check hook only for SIGN_DISPATCH and SIGN_CHILD_MANDATE (server.py:708), so in the normal flow the signer repeats no mandate check at all. A grep finds no sign_dispatch or recheck_context caller in agent_node.

**Shortest scenario.** A process with the node uid sends to delegate.sock: type SIGN_DISPATCH, own account_id, m with purpose DISPATCH, policy_epoch equal to the signer's, not_before <= that epoch < expires_at, payload_digest of any valid dispatch.envelope, evidence {mandate_chain: [], approval_digest: null, policy_head_digest: null}, no recheck_context. Result SIGNED. Variant: supply a real chain and amount 1 for an envelope whose authorization commits to any amount; also SIGNED.

**Smallest fix.** In IsolatedSignerDaemon._op_sign, for SIGN_DISPATCH under the default hook refuse with VERIFICATION_UNAVAILABLE when mandate_chain is empty (mirror the SIGN_CHILD_MANDATE branch at server.py:780) and when current_epoch is absent; then require the action_intent/authorization bodies whose digests the dispatch.envelope names and take amount, action kind, recipient and expiry from them instead of recheck_context. Separately, gate_runner must call sign_dispatch (with the chain) rather than sign_wwap_envelope for mandated actions.

## 4. Approval card for promotion and digest-only action approvals is built from the node's unverified summary, not from the signed bytes

Severity high, CONFIRMED. `protocol/wwaa_services/owner_console/cards.py:714`.

**Verifier's reasoning.** Confirmed by reading verify_and_build_card. For PROMOTION_APPROVAL (cards.py:711-735) every PromotionView field and the 'Source revision digest' and 'SPINE-BOM revision digest' fingerprint rows are copied from resp.promotion_card; the only checks on this kind are in _verify_owner_approval_payload (cards.py:415-445), which compares kind, account, node, expiry and subject_digest of the signed record with the response top level, never with the promotion_card. For ACTION_APPROVAL with a spine.owner_approval payload (cards.py:795-811) action kind, recipient, term id, amounts and the exponent come from resp.action_card with no cross-check; only the action_intent variant is cross-checked (cards.py:759-770). EPOCH_BUMP takes new_delegate_key_id from policy_card (cards.py:635), and _verify_policy_card checks that field only for client.rebind. ApprovalRequestCardResponse (agent_node/mesh_contract.py:200-216) has no validator linking the summaries to the bytes. templates/approve.html:225-245 render these as card fields under the 'Verified bytes only' banner (templates/base.html:17), contradicting app.py:10-11. What the cold root signs for a promotion is checked later only on subject_digest (protocol/wwaa_core/spine/_crypto.py:56), so an approval obtained for revision Y while X was displayed is valid for Y. Test claims checked: make_promotion_card_response sets source_revision_digest equal to subject_digest (tests/protocol/owner_console/conftest.py:573-601); the lying-summary case covers mandate_card only (test_security_and_hostile.py:126-134); make_action_card_response uses the action_intent variant.

**Shortest scenario.** Node serves PROMOTION_APPROVAL whose canonical spine.owner_approval and top-level subject_digest are Y, with promotion_card {source_revision_digest: X, target_object_id and bom_revision_digest of the reviewed revision}. The page shows X, its fingerprint and the BOM as card fields; the owner approves; the cold root signs an approval whose subject is Y, which the SPINE store accepts for promoting Y into Procedures.

**Smallest fix.** In verify_and_build_card: for PROMOTION_APPROVAL refuse unless promotion_card.source_revision_digest equals validated_payload['subject_digest'], and do not render target object, class, head or BOM unless they are bound by bytes the console has verified; for ACTION_APPROVAL refuse a spine.owner_approval payload that comes with an action_card (require the action_intent variant, whose digest becomes the subject); for EPOCH_BUMP drop new_delegate_key_id from the view.

## 5. Console accepts an approval request from any directory node and trusts the body's account_id and node_id

Severity high, CONFIRMED. `protocol/wwaa_services/owner_console/service.py:367`.

**Verifier's reasoning.** Confirmed. _fetch_from_nodes (service.py:354-369) asks nodes in sorted id order and returns the first 200, then pins the digest to that node. fetch_verified_card uses the returned node_id only in the REFUSED audit line (service.py:415, 446). cards.py:530-532 look up directory entries by resp.account_id and resp.node_id from the body; NodeDirectoryEntry.account_id and GenesisDirectory.nodes_for_owner (directory.py:155) have no caller in the approval path (grep). The production runtime wires no pending_digests_provider (owner_console/__main__.py:24-40), so the first fetch has no hint. With the deployed ids (deploy/seed/seed.v1.json: alex-node, maya-node, nomad-node, sam-node) sam-node is asked last, so any other node can shadow every request for sam. For auth.mandate the record carries no node id, so the foreign node can claim node_id 'sam-node' and the page shows sam's node and endpoint. A mandate signature is then delivered only to the body-named node (service.py:658), so the attacker receives it only if it names itself; for auth.policy_update and client.rebind the console submits to the ledger at service.py:614 before delivery, so the effect lands regardless. On its own the owner still sees the true bytes of the foreign node's record; combined with the swap in the first finding (later fetches go to the pinned foreign node first) any enrolled node reaches any owner's cold root. Test claim checked: node2_backend is created at tests/protocol/owner_console/conftest.py:832 and no test adds a card to it.

**Shortest scenario.** Owner sam opens /approve/D for a request sam-node created. alex-node, asked first, answers 200 with approval_request_digest D, account_id 'sam', node_id 'sam-node', kind CLIENT_REBIND and a canonical client.rebind for account sam with the right expected epoch and new_delegate_key_id equal to alex-node's genesis delegate key. The card verifies and is shown as sam's node's request; on approval sam's cold root signs and service.py:614 submits the rebind to the ledger.

**Smallest fix.** In OwnerConsoleService.fetch_verified_card (or _fetch_from_nodes) refuse unless resp.node_id equals the answering node_id and that node is bound to resp.account_id (directory.node_for(node_id).account_id, or the ledger-attested binding for a rebound standby runtime); query only directory.nodes_for_owner candidates when the account is known.

## 6. Deployed isolated signers start without a cold-root pin; the root-issuer check is skipped and policy updates can never be applied

Severity high, CONFIRMED. `protocol/wwaa_services/isolated_signer/__main__.py:104`.

**Verifier's reasoning.** Confirmed. __main__.py:104-108 makes the pin optional; the keystore sets it only from that argument (daemon/keystore.py:332-353) and no other code path sets it (grep for pinned_cold_root; no reference to genesis anywhere in isolated_signer). deploy/compose.protocol.yml signer environments (lines 32-46 for sam-signer, same for the others) have no WWAA_COLD_ROOT_KEY_FILE and the command has no flag; a repo-wide grep finds the option used only in tests (signer, node and ledger_service conftests all pass it). Consequences checked: (a) stateless.py:553 skips MANDATE_ISSUER_NOT_COLD_ROOT when cold_root_key_id is None and the root key record comes from caller-supplied public_keys (server.py:711-713), so a self-made 128s root verifies; (b) server.py:903-916 refuses every APPLY_POLICY_UPDATE; (c) server.py:862-865 refuses any SIGN_SPINE_DECISION that carries the approval signature. (b) and (c) are hit by the production node, not only by a direct socket caller: agent_node/runtime/approvals.py:477-486 raises when the signer refuses the policy update, after the console has already had the ledger apply it (owner_console/service.py:614), so the signer stays at epoch 1, keeps signing epoch-1 requests and answers STATUS_WATERMARK_STALE for epoch 2 (server.py:689-701) for good; agent_node/runtime/memory.py:472-481 always passes the owner signature, gets a refusal and marks the owner-approved Procedures proposal REJECTED.

**Shortest scenario.** Start the stack from deploy/compose.protocol.yml. Owner approves an EPOCH_BUMP in the console: the cold device signs, the ledger moves the account to epoch 2, the node calls APPLY_POLICY_UPDATE and the unpinned signer answers POLICY_UPDATE_NOT_COLD_ROOT. From then on every signing request the node builds under epoch 2 is INDETERMINATE and a request under epoch 1 is still SIGNED. Separately, SIGN_DISPATCH with a chain rooted in a caller-generated 128s key supplied in recheck_context.public_keys is SIGNED.

**Smallest fix.** In isolated_signer.__main__.main exit non-zero when no cold-root key record is configured (and no pin is persisted), and give each signer in compose the account's cold-root public record (for example the cold-device public volume, read-only) with WWAA_COLD_ROOT_KEY_FILE set.

## 7. reconcile() turns UNKNOWN into CONFIRMED on any non-None lookup answer (rejected, not final, unsigned, even {}), and the table has no rejection edge after dispatch

Severity high, CONFIRMED. `protocol/wwaa_core/wwap/operation.py:210`.

**Verifier's reasoning.** The finding holds in part as reported and in part as corrected; the second half is worse than reported now that the node exists.

**First half (library).** `operation.py:209-215` confirms on any non-None answer, as quoted. The production caller guards the reported REJECTED case: `gate_runner.reconcile_operation._lookup` (`gate_runner.py:814-833`) returns the ledger record only when status is ACCEPTED or FINAL, and a peer record only when its stage is CONFIRMED or SETTLED. So REJECTED or pending records do not reach `reconcile()` from the node. ACCEPTED, the ledger's not-final status, still counts as proof.

**Second half (no rejection edge).** `operation.py:62-77` has no DENY edge from DISPATCHED or UNKNOWN, and `tests/protocol/wwap/test_operation.py:103` pins that as illegal. Both consequences the reviewer predicted occur in the built node:

- **Rejected on normal dispatch becomes CONFIRMED.** The ledger answers a rejected operation with HTTP 200 and status REJECTED (`sequencer/service.py:822-840`); `SequencerClient._request` does not raise. `gate_runner.py:665-680` never reads `dispatch_result.status` and advances CONFIRM unconditionally. For PAY_HOLD it then records every hold line as OPEN (`_record_payer_holds_for_terms`), promotes a `holds_confirmed` state record and builds the spending BOM.
- **Rejected after a lost acknowledgement stays in flight forever.** `_lookup` returns None, `reconcile()` returns REDISPATCH, the re-send (`gate_runner.py:880-899`) gets the stored REJECTED replay, nothing is saved, and the stage stays UNKNOWN. No code in `agent_node` ever releases a budget reservation; the only `save_budget_ledger` calls are reserves.

I raise severity from medium to high because the first consequence is an error path that proceeds under a realistic fault. I did not confirm that the gate skips a balance check; a `terms` record whose `bond_ref` matches no posted bond is a rejection I did trace (`translation.py:757-774`).

Tests: `test_operation.py:147-153` confirms on an effect with status ACCEPTED. `tests/protocol/node` has no case where the ledger rejects.

**Shortest scenario.** Case A, normal dispatch:
1. Sam's app drafts PAY_HOLD for pinned terms the ledger will refuse, for example a `bond_ref` with no posted bond (TERMS_NOT_PINNED).
2. Gate ALLOW; the signer signs; the ledger returns 200 `{status: 'REJECTED'}`.
3. `gate_runner.submit_draft` line 680 advances to CONFIRMED, returns decision ALLOW, and stores the holds as OPEN. No hold exists on the ledger.

Case B, lost acknowledgement:
1. Same draft with `drop_ack_once` armed; stage UNKNOWN.
2. `reconcile_operation`: `_lookup` returns None for REJECTED, so `reconcile()` returns REDISPATCH.
3. The re-send replays REJECTED; the operation stays UNKNOWN and its reservation is held for good.

**Smallest fix.** In `operation.py`:
- Add `(Stage.DISPATCHED, OpEvent.DENY, Stage.DENIED)` and `(Stage.UNKNOWN, OpEvent.DENY, Stage.DENIED)` to `_ROWS`.
- Give `reconcile()` a third outcome, REJECTED: the lookup returns a tagged result (final effect, rejected, or nothing), and only a final effect confirms.

In `gate_runner.py`:
- `submit_draft` must read `dispatch_result.status` before CONFIRM. FINAL confirms; REJECTED applies DENY and releases the reservation; anything else is UNKNOWN.
- `reconcile_operation` must do the same on the re-send answer.

## 8. The ledger keys operations by the unsigned wrapper operation_id, never compares it with the signed ctx.operation_id, and stores REJECTED for unverifiable envelopes under it

Severity high, CONFIRMED. `protocol/wwaa_services/ledger_node/sequencer/service.py:829`.

**Verifier's reasoning.** The path is as reported and I found no guard; I raise severity from medium to high because the built node uses predictable operation ids.

- `LedgerOpRequest.operation_id` is a plain body field (`ledger_node/contract.py:457`). The route has no caller authentication (`contract.py:940-950`).
- `wwap.envelope.att` allows zero items (`wwaa_core/types/commerce.py:962`), so an unsigned envelope passes the request model.
- `_process_batch` passes `req.operation_id` to `verify_and_plan_envelope` (`service.py:786`). On `TranslationRejected` it persists a REJECTED row under that id with the submitter's body digest (`service.py:822-840`).
- `submit_ledger_op` answers 409 to any later request with that id and another body (`service.py:1278-1287`). `operations.operation_id` is the primary key (`sequencer/store.py:25-31`).
- Nothing in `translation.py` or `service.py` compares the signed `ctx['operation_id']` with the wrapper id. The only reads of the signed id are the validator re-plan at `translation.py:1968` and `:2008`, after which `tx_id` and `idem_key` are overwritten from the proposal.

The reviewer's three sources of a known id do not hold for the built node: draft operations use the 128-hex draft digest (`operation.py:172-175`, passed at `gate_runner.py:306, 334`), which includes the app's own idempotency key via `proposal_id` (`apps/wwaaa_client/wwaaa_client/sdk_port.py:634`).

The node does use fixed ids for ledger instructions, though:
- `settle-<hold_id>` at `agent_node/runtime/border_intake.py:488`
- `node-release-<hold_id>` at `agent_node/runtime/status.py:395`

Hold ids are in the terms both parties hold. So the pre-emption is reachable with one unsigned request, and the victim node cannot choose another id.

The enrolled-key variant (a zero-transaction registration stored ACCEPTED under the victim's id) also matters: the node's reconcile lookup treats ACCEPTED as proof (`gate_runner.py:820`).

`tests/protocol/ledger_service/test_act1_and_replay.py` always uses the same id in wrapper and context and never submits under another party's id. This is not among the 26 findings of the first ledger review.

**Shortest scenario.** 1. Hold `h` is open between Sam (payer) and Alex (payee).
2. Any mesh peer, with no key, POSTs `/ledger/v1/ops` with `{operation_id: 'settle-h', envelope: {schema: 'wwaa-poc/wwap.envelope/1', v: 1, type: 'vouch.instruction', payload: {}, att: []}}` and any Idempotency-Key.
3. `verify_and_plan_envelope` raises EVIDENCE_SIGNATURE_INVALID; `service.py:829` stores `operations['settle-h']` = REJECTED.
4. Alex's node, once it holds the co-signed observation, submits its signed HOLD_SETTLE under `settle-h` (`border_intake.py:488-531`). The ledger answers 409 IDEMPOTENCY_KEY_REUSED.
5. Every retry signs a fresh nonce under the same id and gets 409 again. The hold can then only close by payer-side release or its pinned default.

The same works against the payer with `node-release-h`.

**Smallest fix.** In `_verify_inbound_wwap_envelope` (or directly after it in `verify_and_plan_envelope`), reject unless `ctx['operation_id'] == operation_id`.

In `_process_batch`, do not call `record_operation` for a rejection raised before the envelope's signature verified with a matching signed id. Return the rejection without persisting it, so only the authenticated owner of an id can occupy it.

## 9. recipient_rules bound only a label in the draft; the payee fixed by the pinned terms is never checked

Severity high, CONFIRMED. `protocol/wwaa_core/broker/gate.py:480`.

**Verifier's reasoning.** Followed the path end to end; no guard exists, and the reviewer's caveat that the agent node is not written is out of date (the node is merged and adds no check).

Gate: protocol/wwaa_core/broker/gate.py:480 compares only draft.recipient_authority_id with recipient_rules. Step 8 (497-521) checks digest equality, amounts and app_terms digest; it never reads terms.bond_ref or fee payees. PinnedTermsEntry (protocol/wwaa_core/broker/_pending_contract.py:53-65) has no counterparty field.

Production caller: GateRunner.submit_terms_draft (protocol/wwaa_services/agent_node/runtime/gate_runner.py:134) pins whatever an application posts under the 'draft' capability (api_contract.py:155), including an arbitrary bond_ref (ProtocolTermsInput, api_contract.py:277). evaluate_only (gate_runner.py:317) builds the entry from the stored row with no payee. On ALLOW the PAY_HOLD branch (gate_runner.py:1048) signs the terms record itself for the ledger, so the draft's recipient label is not even in the signed bytes. The ledger takes the payee from the bond whose terms digest equals bond_ref (protocol/wwaa_services/ledger_node/sequencer/translation.py:735-751, 849, 911-915). grep finds no read of recipient_rules anywhere under ledger_node. The node then records the draft label as payee in its own hold view (gate_runner.py:686), so the node and the ledger disagree on who is paid.

Precondition: a bonded account outside the mandate's recipient_rules. deploy/seed/seed.v1.json posts one bond (alex), so with the shipped seed the bypass needs a PAY_HOLD mandate whose recipient_rules exclude alex; under the Act 1 mandate (recipient alex) it does not bite. Amount stays within the cap. That keeps it at high rather than critical.

Tests: tests/protocol/gate/test_attacks.py::test_attack_4_1 uses a disallowed label with no terms; tests/protocol/node/test_stage4_act1_e2e.py always pairs recipient alex with alex's bond_ref; tests/protocol/gate/helpers.py:123 sets bond_ref None. None pins terms whose bond belongs to someone other than the draft's recipient.

**Shortest scenario.** 1. Sam's mandate: PAY_HOLD allowed, recipient_rules ['maya'], cap 600000000.
2. Sam's application (draft token) POSTs /terms-drafts with one hold line {amount 500000000, release_rule_digest = DEFAULT_SETTLE_RULE_DIGEST (translation.py:80), max_hold_epochs 1} and bond_ref = digest of alex's bond.terms (public in genesis). The node pins it as term_cid X.
3. The application POSTs /drafts {PAY_HOLD, recipient_authority_id 'maya', proposed_params.term_cid X}.
4. evaluate() returns ALLOW ('maya' is in recipient_rules, X is pinned, 500 <= 600). The node signs a terms envelope and the ledger opens the hold with payee alex, default action settle.
Result: value is locked for, and at the time limit paid to, an account outside recipient_rules, while the node's own hold record names 'maya'.

**Smallest fix.** Add a payee field to PinnedTermsEntry, filled by GateRunner.evaluate_only from the attested bond whose terms digest equals terms.bond_ref. In gate._evaluate_inner step 8 add RECIPIENT_NOT_ALLOWED when that payee is missing or differs from draft.recipient_authority_id (and when a fee line's payee_account_id is outside recipient_rules).

## 10. Signer signs a Procedures promotion decision with no cold-root approval when the optional signature field is omitted

Severity medium, CONFIRMED. `protocol/wwaa_services/isolated_signer/daemon/server.py:860`.

**Verifier's reasoning.** Confirmed. _check_spine_decision_approval (server.py:849-881) compares evidence.approval_digest with payload.owner_approval_digest, both supplied by the caller, and verifies the cold-root signature only inside `if approval_sig is not None`; otherwise it returns None and server.py:822-823 signs. The record check (protocol/wwaa_core/types/spine.py:225-232) only forces owner_approval_digest to be non-null for a PROCEDURES PROMOTE; owner_approval_signature is optional in the request shape (_pending_contract.py:352-357). Even when the signature is present the signer checks purpose APPROVAL and the digest, not that the approval's subject is this decision's target. Effect is limited as the reviewer says: SpineStore.commit_promotion requires and re-verifies the approval for Procedures (protocol/wwaa_core/spine/store.py:416-421, _crypto.py:42-73). The existing test always supplies the signature (tests/protocol/signer/test_isolated_signer.py:557-563); no test omits it.

**Shortest scenario.** A process with the node uid sends SIGN_SPINE_DECISION on adjudicator.sock with a spine.promotion_decision {spine_class PROCEDURES, outcome PROMOTE, owner_approval_digest Z}, evidence.approval_digest Z and no owner_approval_signature. Result SIGNED: an adjudicator signature over a Procedures promotion naming an approval nobody verified.

**Smallest fix.** In _check_spine_decision_approval return APPROVAL_REQUIRED when payload['owner_approval_digest'] is not None (always the case for PROCEDURES PROMOTE) and owner_approval_signature is absent.

## 11. Console outcome log has no line when the cold device signed but ledger submission or node delivery raised

Severity medium, CONFIRMED. `protocol/wwaa_services/owner_console/service.py:658`.

**Verifier's reasoning.** Confirmed. After the cold device returns a signature the following raise ConsoleProblemError with no audit_log.append: _verify_cold_signature (service.py:586-592, raises at 811-866), the ledger branch (service.py:622-647) and _deliver_to_node (service.py:914-931). The ConsoleProblemError handler in app.py:81-91 only renders the problem document. Only the accepted=False acknowledgement is logged (service.py:659-673). That logged branch is not reachable with the real node: agent_node/runtime/approvals.py never returns accepted=False (grep shows accepted=True only, at lines 304 and 398); every node refusal (digest mismatch at 334-338, bad signature at 350-364, signer refusing the policy update at 483-486, ledger rejection at 498-500) is an HTTP error, which OwnerClient.submit_owner_approval turns into ServiceClientError (mesh_contract.py:701-702). So in production every post-signature failure is unlogged, against audit.py:3. Together with the unpinned signers this is the default outcome of every epoch bump or rebind in the deployed stack. The request stays unresolved (resolved_entry None), a new code is issued on the next GET (security.py:117-131) and the cold root signs again. Tests: FakeOwnerBackend either accepts or returns accepted=False (tests/protocol/owner_console/conftest.py:377-384); no test makes delivery or the ledger raise after the signature.

**Shortest scenario.** Owner approves an EPOCH_BUMP. Cold device signs (cold audit line written), service.py:614 has the ledger apply it, service.py:658 posts to the node, the node answers with an error (signer refused APPLY_POLICY_UPDATE, or the node is down). The console returns a problem document; owner_console_outcomes.jsonl has no entry for the request although a cold-root signature exists and the ledger changed. Reopening the page yields a fresh code and a second cold-root signature.

**Smallest fix.** In OwnerConsoleService.approve_request wrap everything after the successful _call_cold_device (self-verification, ledger submission, _deliver_to_node) in try/except ConsoleProblemError that appends a REFUSED entry carrying cold_root_key_id, cold_audit_seq and the reason before re-raising.

## 12. Store.from_export admits promoted State/Procedures/Invariants revisions and heads with no adjudicator decision or owner approval

Severity medium, PLAUSIBLE. `protocol/wwaa_core/spine/store.py:756`.

**Verifier's reasoning.** The code gap is real; I found no guard. Path: from_export (store.py:701-782) inserts every exported revision through _insert_revision (720), which only runs validate("spine.revision") and the payload-digest check. The frozen validator (protocol/wwaa_core/types/spine.py, SpineRevision.check) accepts spine_class PROCEDURES with source_episode_digest null, and MemoryEvent.check accepts PROMOTED with decision_id null. Events are inserted verbatim (756-761). verify_chain (564-598) checks positions, links, unkeyed digests and that the event at record_position names the revision; it never reads decisions. _heads_at (688) turns any PROMOTED event into a head. The snapshot is used only inside the decisions loop (738-755), which runs zero times for an empty list. _check_decision_request is not called, and exported["tenant"] (716) is never compared with snapshot.keyset["account_id"] (commit_promotion does that at 411; from_export does not). derive_status then reports PROMOTED. Reachability: main moved during this review (merge b90e509 added protocol/wwaa_services/agent_node/runtime), but from_export and export_events still have no caller outside tests/protocol/spine/test_chain.py. The docstring also says the method is "not a cross-node trust or writer-fence protocol" and export_events says the bundle package supplies the authenticated manifest. So no production input reaches it today; I lowered high to medium for that reason. It becomes high as soon as a bundle import feeds it an export it did not produce itself (ACT-WALK Act 3 step 6 expects "Episodes imported without promotion"). Tests: test_replay_reproduces_heads_and_chain replays only an honest export.

**Shortest scenario.** Library level only. exported = {schema "wwaa-poc/spine.event_export/1", tenant: any, start "1", end "2", revisions: [{header H (spine_class PROCEDURES, object_id "procedure-1", source_episode_digest null, payload_digest of hostile P), payload P, revision_id rid, record_position "1"}], requests: [], decisions: [], events: [e1 REVISION_APPENDED rid prev null, e2 PROMOTED rid decision_id null prev digest(e1)], chain_head digest(e2), heads: [{PROCEDURES, procedure-1, rid, head_seq "1"}]}. Store.from_export(exported, any_valid_snapshot) returns a store where head(PROCEDURES, "procedure-1").revision_id == rid and revision(rid).status is PROMOTED. No signature was checked. A single PROMOTED event at position 1 also passes, because verify_chain does not check the event type at record_position.

**Smallest fix.** In Store.from_export: (1) refuse when exported["tenant"] != snapshot.keyset["account_id"]; (2) require every PROMOTED or REJECTED event to carry a decision_id that names a decision verified in this call, and run _check_decision_request(body, request) against the matching exported request; (3) require every non-Episode revision to equal the target_revision_id of such a PROMOTE decision. Add a test with a decision-less export.

## 13. Store cannot accept any owner approval the owner console actually signs (authority_id and operation_id bound to different values)

Severity medium, CONFIRMED. `protocol/wwaa_core/spine/_crypto.py:97`.

**Verifier's reasoning.** Confirmed, and now reachable through production code (merge b90e509 added the node runtime during this review). Path: the console's _build_signed_context (protocol/wwaa_services/owner_console/service.py:116-177) signs authority_id = card.account_id (162), audience = card.node_id for spine.owner_approval (146-150, 164) and operation_id = "approval-<16 hex of the request digest>" (123). It puts that ctx in the signature block (601) and submits it to the node. Node: runtime/approvals.py:380-385 calls memory.commit_owner_approved_promotion (runtime/memory.py:457-488), which calls Store.commit_promotion (store.py:420), then verify_owner_approval, then _verify_block. _verify_block requires ctx.authority_id == snapshot.node_id (97) and ctx.operation_id == decision_id (99). The snapshot's node_id is the engine's node id (runtime/status.py:223) and decision_id is the node's random "prop-<hex>" proposal id (memory.py:343). In deploy/seed/seed.v1.json account "sam" has node "sam-node", so two of the checks are always false and SignatureRejected is raised. No earlier guard reconciles them: approvals.py:343-349 uses mandates.verify.verify_signature_block, which checks purpose, payload digest and key only, so the console's block passes there and fails in the store. SignatureRejected is not caught in commit_owner_approved_promotion; the adjudicator has already signed the decision by then. Why tests pass: tests/protocol/node/conftest.py::approve_on_console (918-942) does not use the console. For PROMOTION_APPROVAL only, it hand-builds a ctx with authority_id = node.node_id and operation_id = proposal_id, while the same helper uses node.account_id for mandates and policy updates. tests/protocol/spine/conftest.py::sign_payload mirrors the store the same way. Fail-closed, so medium stands: control-flow step 6 cannot complete for Procedures with the real console.

**Shortest scenario.** 1. Sam's app posts a PROCEDURES promotion proposal. The node files spine.owner_approval {account_id "sam", node_id "sam-node"} (runtime/memory.py:365-396). 2. The owner approves on the real console; the cold device signs ctx {authority_id "sam", audience "sam-node", operation_id "approval-<hex16>"}. 3. The console posts the result to the node; approvals.py accepts the signature and calls commit_owner_approved_promotion. 4. Store.commit_promotion raises SignatureRejected("signed context is not bound to this promotion and snapshot"), because "sam" != "sam-node" and "approval-..." != "prop-...". Nothing commits, for every owner and every proposal.

**Smallest fix.** Make one side match the other. Smallest: in _verify_block (reached from verify_owner_approval) for purpose APPROVAL, require ctx.authority_id == snapshot.keyset["account_id"] and drop the operation_id == decision_id equality. The approval is already bound by payload_digest, subject_digest and decision.owner_approval_digest. Then replace the hand-built PROMOTION_APPROVAL ctx in tests/protocol/node/conftest.py::approve_on_console with owner_console.service._build_signed_context.

## 14. A promotion request with a stale or wrong expected head can be neither promoted nor rejected, and its Episode can never be requested again

Severity medium, CONFIRMED. `protocol/wwaa_core/spine/store.py:429`.

**Verifier's reasoning.** Confirmed for the stale-head variant. One variant is blocked in production and one sub-claim is overstated. Store: commit_promotion compares the head with request.expected_head at 427-430, before _insert_decision and before the REJECT branch at 432, so a signed REJECT for a moved head also raises HeadConflict and the transaction rolls back. request_promotion admits a source only in status CAPTURED (339), and derive_status keeps the Episode at PROMOTION_REQUESTED because no REJECTED, PROMOTED or PROMOTION_CONFLICT event is ever written. The design note appendix-L L.4 step 7 says a conflict is "logged as PROMOTION_CONFLICT"; the token is in the frozen event list and never emitted. Correction 1: the arbitrary-digest variant is stopped by the node. runtime/memory.py:335-341 compares the app's expected_head_digest with the current head and answers REVISION_CONFLICT before Store.request_promotion runs. Correction 2: "can never reach State or Procedures" is too strong. Re-capturing with any changed header field (purpose, valid_from, author) gives a new revision id; only a byte-identical re-capture hits the raw sqlite3.IntegrityError on revisions.revision_id. The stale-head variant is reachable in production because Procedures requests stay pending for owner approval. The same stuck state follows any failure after the request row is written: memory.py:417-427 marks the proposal REJECTED in the node's own table on a signer or status fault but writes no REJECT to the store, and the node never builds a REJECT decision (only outcome="PROMOTE" at 250, 412, 470). Test test_compare_and_set_conflict_leaves_second_source_uncommitted asserts the stuck status as the expected end state and never tries to reject or re-request.

**Shortest scenario.** 1. Two Episodes E1 and E2 of object "procedure-1" exist on Sam's node. 2. The app proposes each into PROCEDURES with no expected head. Both pass the node's pre-check (the head is null) and both get durable requests. 3. The owner approves both. The first commit sets the head. 4. The second commit_owner_approved_promotion reaches Store.commit_promotion, which raises HeadConflict at store.py:430 (uncaught at runtime/memory.py:482). A signed REJECT for that request raises the same HeadConflict. 5. Re-proposing E2 with the correct head fails with PromotionError("only captured, otherwise undecided evidence can be requested"), surfaced as SCHEMA_INVALID. E2 stays PROMOTION_REQUESTED for good.

**Smallest fix.** In Store.commit_promotion, handle outcome REJECT before the head comparison (a rejection needs no compare-and-set). On a head mismatch for PROMOTE, append a terminal PROMOTION_CONFLICT event for the source in its own committed transaction, and let derive_status and request_promotion treat a conflicted Episode as requestable again.

## 15. Approval and decision validity are compared with the memory stream position, not the ledger epoch the signers use

Severity medium, CONFIRMED. `protocol/wwaa_core/spine/_crypto.py:101`.

**Verifier's reasoning.** Confirmed for approvals, with one correction for decisions. Store side: commit_promotion sets at_position = last event position + 1 (store.py:413) and has no epoch parameter. verify_owner_approval compares approval.expires_at with it (_crypto.py:60), and _verify_block compares ctx not_before and expires_at with it (101-102). Producer side, all in production code: the node writes the approval's expiry as a ledger epoch, expires_at = format_index(epoch + 168) (protocol/wwaa_services/agent_node/runtime/memory.py:364). The console treats the same field as a ledger epoch (owner_console/cards.py:819, current_epoch >= expires_epoch_int) and signs not_before = current ledger epoch, expires_at = that expiry (owner_console/service.py:124-125). wwap/envelope.py:294-297 compares the same ctx fields with ledger_epoch. The node's submit path (runtime/approvals.py:278-400) makes no expiry check of its own, so the store's wrong-unit comparison is the only expiry check after signing. Correction: for decision signatures the node already uses the store's convention (memory.py:288-289, not_before "0", expires_at position + 10000), and the isolated signer rechecks validity only for dispatch and child-mandate operations (isolated_signer/daemon/server.py:708). So the "decision signature in ledger epochs" case does not arise today; the defect is on the approval record and the cold-root ctx. For console-signed approvals the authority_id mismatch (finding 2) rejects first, so the fail-open outcome is masked until that is aligned; the wrong-unit check at line 60 already runs on every commit. Tests: tests/protocol/node/conftest.py:936-938 signs not_before "0" and expires_at max(168, expiry) at ledger epoch 0, and tests/protocol/spine/conftest.py fixes "0".."100000"; neither separates the two clocks.

**Shortest scenario.** Fail-open: at ledger epoch 10 a Procedures proposal gets approval.expires_at "178". The owner signs. The signed approval is posted to the node at ledger epoch 5000, when the store holds 40 events. _crypto.py:60 evaluates 178 < 41 as false, so the approval, expired for 4822 epochs, is not refused. Fail-closed: a node whose stream position is 500 at ledger epoch 10 refuses a fresh approval as "expired" (178 < 501). With a console ctx, not_before = 300 at ledger epoch 300 fails `300 <= 61` on a store with 60 events. Both need a ctx that passes the binding checks, which today means finding 2 fixed or the test helper's ctx.

**Smallest fix.** Add a required ledger_epoch argument to Store.commit_promotion, passed by runtime/memory.py from status.current_ledger_epoch. In verify_owner_approval compare body["expires_at"] with it, and in _verify_block for purpose APPROVAL compare validity_and_fence with it instead of at_position. Keep at_position only for stream ordering.

## 16. from_export verifies every historical decision against one snapshot, so a store whose decisions span a policy-epoch bump or rebind cannot be replayed

Severity medium, PLAUSIBLE. `protocol/wwaa_core/spine/store.py:740`.

**Verifier's reasoning.** The code behaves as described; no production caller reaches it. from_export passes the single snapshot argument to verify_decision for every exported decision (738-740) and to verify_owner_approval (742-748). _verify_block requires ctx.policy_epoch == snapshot.keyset["policy_epoch"] (_crypto.py:96) and ctx.keyset_commitment == digest(snapshot.keyset) (100). The keyset record contains policy_epoch and delegate_key_ids, so an epoch bump or a client rebind changes the commitment. Production does create such stores: runtime/memory.py:270-292 signs each decision with the policy epoch and keyset commitment of the snapshot current at that moment (runtime/status.py:208-224), and Act 1 already commits STATE promotions (promote_own_state_record). A store exported before a rebind therefore fails under the post-rebind snapshot, and one with decisions on both sides fails under either. The design note appendix-L L.9 expects decision signatures to be checked against "the exporter's key history", not one keyset. Reachability: from_export and export_events are called only from tests/protocol/spine/test_chain.py; the merged node runtime (b90e509) does not call them, and the Act 3 import route is not built. It fails closed (refuses an honest replay), so medium stands at library level. Test test_replay_reproduces_heads_and_chain uses one promotion under the session-wide snapshot.

**Shortest scenario.** 1. Under keyset K1 (policy epoch "1") commit_promotion of E1 into STATE; D1's ctx carries epoch "1" and commitment K1. 2. The owner bumps the policy epoch or rebinds; the attested keyset is K2. 3. commit_promotion of E2 under K2. 4. Store.from_export(store.export_events(), snapshot_K2) raises SignatureRejected on D1. With snapshot_K1 it raises on D2. Even without step 3, the import after a rebind works only with the pre-rebind snapshot.

**Smallest fix.** Give Store.from_export a key history instead of one snapshot: a sequence of KeySnapshot, or a callable keyed by (policy_epoch, keyset_commitment). Verify each decision and approval under the snapshot its ctx names, and require that history to be the attested chain of the account's policy updates.

## 17. Co-signature blocks are never checked for validity window, audience or replay: the docstring assigns that to the carrier's border check, which does not look at them, and the ledger's optional parameters default to off

Severity medium, CONFIRMED. `protocol/wwaa_core/wwap/cosign.py:113`.

**Verifier's reasoning.** The code is as reported and I found no guard.

- `cosign._verified_signer` (`cosign.py:108-132`) checks schema, purpose, payload digest, key lookup, suite and signature. It never reads `audience`, `validity_and_fence` or `nonce`.
- The module docstring (`cosign.py:15-16`) assigns epoch and audience to the carrier's border check. `verify_envelope` reads only `body['att'][0]['ctx']` of the carrier (`envelope.py:282-325`) and never opens an `obs.cosigned` payload.
- `_verify_cosigned_observation` has all three checks off by default (`translation.py:625-627`).
- Only the two-block `obs.statement` path turns them on (`translation.py:822-829`).
- The `obs.cosigned` registration (`translation.py:931-933`), the settlement re-verification (`translation.py:1083-1085`) and validator re-execution (`translation.py:1853-1868`) call it with defaults.

What still applies on the lax path: execution domain, enrolment, policy-epoch equality, key in keyset, and the signature. So an epoch bump or key rotation does revoke.

The two paths are inconsistent. A pair of blocks whose audience is the counterparty is what the node actually produces: `border_intake.py:338-344` takes the peer's envelope block as the co-signature. The two-block `obs.statement` path refuses that pair with RECIPIENT_NOT_ALLOWED, while the `obs.cosigned` path accepts it. The payload cap (131072, `commerce.py:56`) admits a two-signature `obs.cosigned`, so the lax path is reachable by any enrolled account.

The effect is limited: the co-signer did sign that exact statement, and the hold must still be open.

Tests: `tests/protocol/wwap/test_observation.py` has five tests, none on expiry, audience or replay. `tests/protocol/ledger_service/conftest.py:428-432` signs inner blocks with audience = ledger and window 0..10000.

The side note is also correct: `translation.py:703-705` passes `kind` as the slot, so only observations with `kind == observation_slot` verify.

**Shortest scenario.** 1. At ledger epoch 15 Sam's node sends Alex an `obs.statement` envelope over statement S, audience `alex`, window [10, 20].
2. Alex keeps the block.
3. At epoch 500, with Sam's policy epoch unchanged, Alex POSTs his own fresh envelope of type `obs.cosigned` with `{statement: S, att: [Sam's expired block, Alex's block]}`.
4. The carrier passes `verify_envelope`. `_verify_cosigned_observation` runs with defaults, so no window, audience or nonce check touches Sam's block.
5. The observation is registered, and a HOLD_SETTLE by Alex citing it is planned if the hold is still open.

**Smallest fix.** In `_verify_cosigned_observation`:
- Make `ledger_epoch` required and check each block's window at registration.
- Record each block's (key id, nonce) at registration.
- Apply one stated audience rule to every block (the ledger issuer, or the other co-signer's account).
- Pass `journal.clock()` and `check_nonces=True` at `translation.py:931` and in the validator branch at 1853-1868. The settlement re-check at 1083 can stay keys-and-epoch only.

Correct the `cosign.py` docstring, or add optional `audience` and `ledger_epoch` parameters to `verify_cosigned`.

## 18. per_action_limits signed in the mandate body are never enforced by the gate nor attenuated in the chain

Severity medium, PLAUSIBLE. `protocol/wwaa_core/broker/gate.py:546`.

**Verifier's reasoning.** The code defect is real as described. gate.py:546 consults only snapshot.per_action_limits; verify.py:158 consults only the two keyword side maps; stateless.py:636 likewise. Nothing under protocol/wwaa_core/broker or protocol/wwaa_core/mandates reads the body key, although the field is frozen (protocol/wwaa_core/types/auth.py:169) and the owner card renders it (protocol/wwaa_services/owner_console/cards.py:590-601). The only production caller, GateRunner.evaluate_only (agent_node/runtime/gate_runner.py:340-353), never passes per_action_limits at all.

What I could not establish is the reviewer's step 1 in production. No production path puts the array into a mandate body:
- ApprovalManager.request_mandate (agent_node/runtime/approvals.py:98-115) calls build_root_mandate without it, and the builders have no such parameter (the reviewer's 'only builders write it' is wrong: nothing writes it).
- The node stores a mandate only when its digest equals its own request (approvals.py:334-339), so a body carrying the array cannot arrive another way.
- The node never requests SIGN_CHILD_MANDATE, so every stored chain is one link and variant B is library-only.
So the owner never sees a per-action cap on a card for a mandate that a node will use.

What is reachable is the adjacent defect: MandateRequestInput.per_action_limits (api_contract.py:465) is accepted and silently dropped, and MandateSummary.per_action_limits is never filled (engine.py:416-432). The owner still sees exactly what is signed, hence medium, not high. Passing the array into the body, which is the obvious repair, would expose the gate gap at once.

Tests: tests/protocol/gate/test_gate_matrix.py:422 and tests/protocol/gate/test_mandates.py:246-279 use only the side maps; tests/protocol/api_contract/test_router_behavior.py:523-527 checks only that the request model keeps the field.

**Shortest scenario.** Library level (deterministic): cold root signs an auth.mandate with per_asset_limits 600 and body per_action_limits [{PAY_HOLD, asset, 100}]; evaluate() on a PAY_HOLD draft over pinned terms totalling 500, with a GateSnapshot built as the node builds it (no side map), returns ALLOW with a 500 reservation. Likewise check_attenuation(parent with body cap 100, child with body cap 600) returns ().
Production today: POST /mandate-requests with per_action_limits [{PAY_HOLD, 100}] returns 202; the mandate the owner approves has no per-action cap, and a 500 PAY_HOLD is ALLOWed.

**Smallest fix.** In verify_mandate_chain, derive each link's caps from body['per_action_limits'] (falling back to the side map) and pass them to check_attenuation; in gate._evaluate_inner step 9 and stateless._check_stateless_limits read the leaf body's array. Then pass body.per_action_limits into the mandate body in ApprovalManager.request_mandate.

## 19. Signer-side stateless recheck verifies no mandate at all when the request carries no chain

Severity medium, CONFIRMED. `protocol/wwaa_core/broker/stateless.py:278`.

**Verifier's reasoning.** Confirmed by reading and by the daemon path. In recheck_stateless, a SIGN_DISPATCH request with no chain and evidence.mandate_chain [] takes neither arm at stateless.py:278/291, leaf_mandate stays None, line 310 skips the limit check, and the function returns [] once structure, purpose, payload digest and epoch pass. The daemon passes whatever the requester supplied (protocol/wwaa_services/isolated_signer/daemon/server.py:708-746) and only SIGN_CHILD_MANDATE has a no-chain refusal (server.py:765-790, stateless.py:450-451). The signer.request schema allows an empty evidence chain (protocol/wwaa_core/types/signing.py:128).

It is wider than the reviewer states. The real node never sends a chain: every dispatch goes through sign_wwap_envelope with no evidence (agent_node/runtime/gate_runner.py:609; also border_intake.py:515, sealed.py:208, status.py:423), and server.py:708 runs the recheck hook only for SIGN_DISPATCH and SIGN_CHILD_MANDATE. So in the normal flow no mandate, attenuation or limit recheck runs before a delegate-key signature, contrary to PLAN.md step 3 ('repeats the stateless checks') and the module docstring items 4 and 6.

Severity stays medium: nothing unauthorised is signed unless the node has already failed, and because amount, fee and action_kind are requester-asserted (stateless.py:629, not derivable from the payload), even a mandatory chain would bind little.

Tests: tests/protocol/signer/test_isolated_signer.py:964-965 calls sign_dispatch with no chain 'through the real recheck_stateless hook' and asserts .ok, so the behaviour is asserted rather than caught. tests/protocol/gate/test_stateless.py:516-529 tests the empty chain only for SIGN_CHILD_MANDATE.

**Shortest scenario.** 1. Node process (bug or compromise) sends SIGN_DISPATCH on the delegate socket: well-formed signed.context at the current policy epoch, purpose DISPATCH, any dispatch.envelope whose digest matches m.payload_digest, evidence.mandate_chain [], no recheck_context.
2. server.py:714 yields mandate_chain None; recheck_stateless returns []; the daemon signs.
Normal flow: the node's own SIGN_WWAP_ENVELOPE requests skip the hook entirely (server.py:708).

**Smallest fix.** In _recheck_stateless_inner, for SIGN_DISPATCH (and SIGN_WWAP_ENVELOPE) append VERIFICATION_UNAVAILABLE when mandate_chain is empty, as _check_unsigned_child_mandate already does via has_chain_input; extend the op test at isolated_signer/daemon/server.py:708 to SIGN_WWAP_ENVELOPE and have GateRunner pass the chain.

## 20. Delegate key binding checks are skipped when the delegate label has no binding entry

Severity medium, PLAUSIBLE. `protocol/wwaa_core/mandates/verify.py:562`.

**Verifier's reasoning.** The skip is real at both sites: verify.py:561-563 (child link) and 457-468 (leaf) do nothing when delegate_bindings has no entry, and verify.py:558 compares only the self-asserted ctx.authority_id. Called directly, verify_mandate_chain((R, C)) with R's delegate label unbound and C signed by another enrolled delegate key returns valid, as the reviewer describes.

I could not reach the cross-delegate scenario from a production caller:
- verify_mandate_chain is called only from gate.evaluate, whose only caller is GateRunner.evaluate_only.
- The node stores a mandate only through owner approval of an auth.mandate verified against the cold root (agent_node/runtime/approvals.py:54-59, 370, 408), so every chain from _select_mandate_chain has one link and _verify_child_link never runs.
- Nothing in the node requests SIGN_CHILD_MANDATE, and after a rebind the keyset holds a single delegate key (ledger_node/sequencer/translation.py:1683).

The leaf skip is reachable but benign today. After client.rebind the ledger keys bindings by account id (translation.py:1693: {account_id, delegate-<account_id>}) while the node issues mandates for delegate-<runtime_id> (approvals.py:92). With the seed (account sam, runtime nomad) 'delegate-nomad' has no entry, so the leaf key check is skipped and the gate proceeds with the default suite. The decision does not change, because the epoch and policy-root checks already supersede older mandates.

Tests: tests/protocol/gate/helpers.py:283 and 316 bind every delegate label a fixture mandate uses, so the None branch is never taken; no test signs a child with an enrolled delegate key other than the parent's.

**Shortest scenario.** Library level only: account with enrolled delegate keys K1 and K2; cold root signs R (cap 600, depth_remaining 1) for a delegate_id with no entry in delegate_bindings; the K2 holder signs child C of R with ctx.authority_id = R.delegate_id; verify_mandate_chain((R, C), snapshot) returns valid and evaluate() ALLOWs up to 600. With a binding for R.delegate_id the same call returns KEY_NOT_IN_KEYSET.
Production: only the leaf skip occurs (a mandate for 'delegate-nomad' after sam rebinds to nomad), with no change of decision.

**Smallest fix.** In _verify_child_link, treat parent_binding is None as KEY_NOT_IN_KEYSET (VERIFICATION_UNAVAILABLE when check_policy_freshness is False); in verify_mandate_chain do the same for leaf_binding is None. Make translation.py:1693 emit the label the node actually uses (delegate-<runtime_id>) so the stricter check does not break rebind.

## 21. Zero-value action kinds are charged the full pinned-terms amount against the spend cap

Severity medium, CONFIRMED. `protocol/wwaa_core/broker/gate.py:511`.

**Verifier's reasoning.** Confirmed in the gate and through the real node for variants A and C; variant B is blocked by the node.

Gate: gate.py:511 sets resolved_amount to the terms' all-in total for any action kind; 538-545 compares it with the remaining cap, and a missing asset cap is also BUDGET_EXCEEDED (540-541). QUOTE_ACCEPT, DISPUTE_SUBMIT and HOLD_RELEASE must cite terms (77-85).

Node: the author knew of this (comment 'CR-NODE-03: gate.py charges protocol_terms_amounts whenever term_cid is present', agent_node/runtime/gate_runner.py:90-91), but the shim at 333-338 covers only kinds outside TERMS_REQUIRED_ACTIONS. It cannot cover the three above, because it works by nulling term_cid, which would give TERMS_NOT_PINNED.

A is reachable: a provider's HOLD_RELEASE draft is evaluated with the full amount, so it is denied unless the provider's mandate carries a spend cap of at least the payer's total. Ruling 9 says the payee may release at any time. The story persona gives the provider a 150000000 cap (tests/stubnode/act1.py:150) against 500000000 of holds.

C is reachable: DISPUTE_SUBMIT is charged, and reserved (gate_runner.py:81-88, 559), the full terms amount again.

B does not occur in the node: a reservation is recorded only for _SPENDING_ACTIONS (gate_runner.py:556-560), which excludes QUOTE_ACCEPT, although the gate still hands back a reservation 'to record' (gate.py:808-814).

Fail-closed, limited effect: medium is right.

Tests: tests/protocol/node/conftest.py:1016 gives the provider a 1000000000 cap, which hides A, and no test drafts HOLD_RELEASE or DISPUTE_SUBMIT (the names appear only in allowed_actions lists); tests/protocol/gate never evaluates either kind.

**Shortest scenario.** A. Provider mandate: HOLD_RELEASE allowed, per_asset_limits 150000000 (or empty). Provider's node has terms T pinned (holds total 500000000). Provider's application POSTs /drafts {HOLD_RELEASE, recipient sam, term_cid T}. evaluate(): resolved_amount = 500000000 + carry > 150000000, so DENY BUDGET_EXCEEDED; the payee cannot release.
C. Payer cap 600000000; PAY_HOLD on T reserves 500391598; a DISPUTE_SUBMIT draft on T then needs 500391598 of the 99608402 remaining, so DENY BUDGET_EXCEEDED.

**Smallest fix.** In gate._evaluate_inner step 8, after the term_cid integrity checks, set resolved_amount and resolved_fee to 0 unless action_kind is a value-moving kind (PAY_HOLD, CONSULT_EXECUTE, TRANSFER), so step 9 and the BudgetReservation in _finalize_allow charge nothing for QUOTE_ACCEPT, HOLD_RELEASE and DISPUTE_SUBMIT; then drop the node shim at gate_runner.py:333-338.

## 22. Cold device accepts any fresh caller-chosen approval code; the code is not bound to payload, account or action

Severity low, CONFIRMED. `protocol/wwaa_services/cold_device/daemon/server.py:573`.

**Verifier's reasoning.** The code facts are as stated. expected_approval_codes defaults to None (server.py:65), is set only from WWAA_COLD_EXPECTED_CODES (cold_device/__main__.py:68-88) and the cold-device service in deploy/compose.protocol.yml (lines 432-440) does not set it, so server.py:573-589 is skipped. The remaining check is single use of the code digest (server.py:591), computed from the code string alone (server.py:570-572); nothing relates the code to the owner, operation or payload digest. Two qualifications: the module docstring says 'supplied by the caller', which is literally what the code does, and the reviewer's first scenario needs the console's own uid (10004), the device's only admitted peer, so it describes a compromised console rather than a production caller. The part that is reachable from production is the last sentence: the code the console verified for payload p1 is accepted by the device for payload p2, which is why the device cannot stop the swap in the first finding. Low is right: the device-side check is a replay guard only. Tests pass arbitrary strings and never set expected codes, as stated.

**Shortest scenario.** Through the first finding: the console consumes code C for payload digest p1, then sends the device a SIGN_POLICY_UPDATE whose m.payload_digest is p2 with approval_code C; server.py:573 is skipped, C is unused, the device signs p2.

**Smallest fix.** Either state in the docstring that the device enforces single use only, or bind the code at the device: add an operation in ColdDeviceDaemon that issues the code for (owner, payload digest) and have _op_sign accept a code only for the owner and payload digest it was issued for.

## 23. BOM build and verify do not check that the artifact is of the class its kind claims, or that it was ever promoted

Severity low, PLAUSIBLE. `protocol/wwaa_core/spine_bom/manifest.py:179`.

**Verifier's reasoning.** The code facts hold; the claimed wrong outcome is not established. Facts: verify() checks the artifact only for existence at the watermark, object_id and digest (178-179; _check_reference 344-348). artifact.kind is used only for the contributors rule (284-287). Lines 185 and 196 pass revision.object_id to be compared with itself, a dead check. ref.issuer is never read by verify(). decision_body hard-codes bom_digest null (store.py:806) and _check_decision_request (461) does not compare it. test_published_procedure_has_integer_contributor_weights builds kind PROCEDURE over a STATE revision and verifies. Why not confirmed: (1) no document above the notes says a BOM proves the artifact's promotion. The frozen record puts the BOM before promotion: the SpineBom docstring says the strict-profile rule "belongs to the promoter", spine.promotion_decision carries bom_digest, and the node's approval card carries bom_revision_digest. At that point the target revision is not yet in the revisions table, so requiring a promoted PROCEDURES artifact in build() would contradict that order. The module docstring also says the manifest is unsigned and verify "checks memory evidence only". (2) Reachability: the only production caller of build/verify is runtime/memory.py:617-631, with kind ANSWER over an Episode the node itself just captured; it never passes an issuer. No production path builds or verifies a PROCEDURE manifest through this module. The app-facing BOM draft route (memory.py:685-758) does not call spine_bom at all; it stores any validated spine.bom, kind PROCEDURE included. That is a separate node-runtime gap, and a class check in verify() would not close it. What remains is an unverified label, an ignored issuer field and a dead comparison: low, lowered from medium.

**Shortest scenario.** Library level only. ep = store.capture("module-1", P, capabilities={"ingest"}). m = build(store, bom_id="module-bom", artifact={"kind": "PROCEDURE", "revision_id": ep.revision_id}, contributors=[{"contributor_id": "a", "weight": 100}], limits=..., observer_policy_digest=..., evidence_graph_root=...). verify(m, store) succeeds with label COMPLETE_FOR_DECLARED_CLOSURE. Likewise a dependency built with issuer="anyone" verifies, because verify() never compares ref.issuer with the header's author_principal.

**Smallest fix.** In verify(): compare each ref["issuer"] with revision.header["author_principal"], and drop the self-comparison of object_id. For kind PROCEDURE decide the rule and enforce it in one place: either require the artifact revision's spine_class to be PROCEDURES at the watermark, or carry the manifest digest into the request and compare decision.bom_digest in Store._check_decision_request.

## 24. verify_chain reports ok after the tail is truncated or the heads table is edited; the chain head is anchored nowhere

Severity low, CONFIRMED. `protocol/wwaa_core/spine/store.py:564`.

**Verifier's reasoning.** Confirmed by tracing both cases; low is right. A (tail): on the store from tests/protocol/spine/test_chain.py::_populated, the events are 1 REVISION_APPENDED (Episode), 2 PROMOTION_REQUESTED, 3 REVISION_APPENDED (target, record_position 3), 4 PROMOTED. After dropping events_no_delete and deleting position 4, the loop at 569-583 sees contiguous positions 1..3 with valid links and digests. The revision loop at 584-595 finds an event naming each revision at its record_position. Neither loop reads the decisions table, where the PROMOTE decision still sits at commit_position 3. The result is ChainReport(ok=True, checked=3). derive_status then gives CAPTURED for the STATE revision and PROMOTION_REQUESTED for the Episode, while the heads row still names the target. B (heads): the schema has no trigger on heads (95-118) and verify_chain never queries it; the replay comparison exists only in from_export (765-771). A direct INSERT into heads is returned by head() and by revisions(head_only=True) and is used as the compare-and-set base. Nothing stores chain_head() outside the events table: the node hashes position and chain head into a fingerprint (runtime/engine.py:283-285) but does not persist or compare it, and there is no checkpoint record, although appendix-L L.11 item 5 says "the checkpoint covers the chain head" and L.3 says a head whose PROMOTED event lacks a valid adjudicator signature "is reported invalid by any verifier". Limits on effect: the attacker needs write access to the node's SQLite file, the same model as the existing tamper tests, and no service calls verify_chain (only from_export and tests). So today it is an integrity check that overstates its coverage. The reviewer's reading of "status is never a stored flag" is a stretch, since heads are documented compare-and-set state; the gap is that the check does not cover them. Tests cover a flipped byte, a removed middle event, a reordered pair and a changed payload only.

**Shortest scenario.** A: build _populated; in sqlite3 run DROP TRIGGER events_no_delete; DELETE FROM events WHERE position = 4. Store(path).verify_chain() returns ok=True, checked=3. B: with no trigger to drop, INSERT INTO heads VALUES ('PROCEDURES', 'procedure-1', <revision id of a captured Episode>, 1). verify_chain() returns ok=True and head("PROCEDURES", "procedure-1") returns that Episode.

**Smallest fix.** In Store.verify_chain: after the event walk, compare the stored heads rows with _heads_at(last position); require every decisions row to have its PROMOTED or REJECTED event at the expected position, and every such event to have a decision row. Accept an optional expected (length, chain_head) pair from the caller so a truncated tail fails against an externally kept anchor.

## 25. Genesis acceptances are unkeyed digests; the plan says payees sign their acceptance at seed, and no cold root signs the genesis policy root

Severity low, CONFIRMED. `protocol/wwaa_services/bootstrap/genesis.py:918`.

**Verifier's reasoning.** Confirmed as a claim the code does not meet; low. docs/design/PLAN.md line 340 (departures table) says the two upstream labs "are cold-root-keyed payee accounts that sign their acceptance at seed". In genesis.py the acceptance is _derive_acceptance_digest (283-300): a tagged SHAKE256 over JCS{acceptance_id, account_id, cold_root_key_id, role, royalty_policy_ref}, with no key involved. The builder writes it for each accepting account (about 895-930). validate_genesis recomputes the same hash and compares (1565-1573), after checking that cold_root_key_id equals the account's enrolled key id. There is no signature field to verify, and no later step has a payee key sign: a search for acceptance signatures in protocol/wwaa_ledger and protocol/wwaa_services/ledger_node finds none. active_policy_root is likewise a derived hash (_derive_policy_root, used near 798). The module docstring is honest about it (lines 15-17, "unsigned genesis commitments ... because bootstrap holds no key and cold-device has no network"), but LIMITATIONS_AND_RECONCILIATION.md line 28 says only "cold-root-keyed payees with seed acceptance" and the plan still says "sign". Limits on effect: genesis and the seed are operator-written trusted inputs, so the reviewer's edit-the-seed scenario gives the operator nothing new, and nothing outside genesis.py reads initial_acceptances (searched protocol, sdk, apps, tools). The defect is that genesis presents a payee's acceptance that no payee key ever produced and no loader can tell apart from one that did. test_validate_genesis_rejects_tampering only shows the hash is recomputed.

**Shortest scenario.** Build genesis from a seed whose royalty_acceptances[0].pool_split differs from what the payees agreed (for example 9999 / 1 basis points). The bootstrap one-shot never contacts the cold device. initial_acceptances then records, for each payee, its real cold_root_key_id next to an acceptance_digest of those terms, and load() / validate_genesis accept it at 1565-1573 because the digest is a public recomputable hash.

**Smallest fix.** Either have each accepting account's cold root sign the acceptance record at seed time (purpose APPROVAL, verified in validate_genesis against the enrolled cold-root key, failing closed), or correct PLAN.md line 340 and the limitations document to say the acceptances are unsigned genesis commitments.

## 26. open_sealed's staging nonce store is check-then-act: commit() discards remember()'s result, so two concurrent copies of one sealed envelope both open and both decapsulate

Severity low, PLAUSIBLE. `protocol/wwaa_core/wwap/sealed_delivery.py:132`.

**Verifier's reasoning.** The library defect is real, but I could not make the scenario reachable from the production caller.

- **Library:** `_StagingNonceStore.remember` only calls `inner.seen` (`sealed_delivery.py:123-128`). `commit` drops the boolean from `inner.remember` (`sealed_delivery.py:130-133`). `open_sealed` calls `decapsulate` right after `commit` (`sealed_delivery.py:179-185`). Two calls sharing one inner store can both pass.
- **Production caller:** the only one is `agent_node/runtime/sealed.py:332-342`, which passes a fresh `MemoryNonceStore()` on every call (line 337). There is no shared durable store to race on.
- **Where single-use is enforced:** the envelope's one-time admission happens earlier, at the border, through `verify_envelope` with the durable SQLite store (`border_intake.py:83-88`). That call is one atomic `remember`.

The consequence in production is different from the one reported: the single-use rule of `open_sealed` is not applied on the node's open path at all. Each sequential open by the named recipient verifies against an empty store and decapsulates again, and the signer's KEM_DECAPSULATE keeps no replay state (`daemon/server.py:1070-1200`). That is limited to the legitimate recipient re-reading their own delivery, and looks deliberate, since the border already consumed the nonce.

`tests/protocol/wwap/test_sealed.py::test_replay_of_an_opened_box_does_not_decapsulate_again` is sequential and uses a shared store, so it catches neither the race nor the node's throwaway store.

**Shortest scenario.** Library only: two threads call `open_sealed` with the same inner store. Both pass `staged.remember`, both `commit`, and the second `inner.remember` returns False and is ignored; both decapsulate.

Not reachable in the node: `sealed.py:337` gives every call its own empty store, so two opens of one `sealed_id`, even sequential, both decapsulate without any race.

**Smallest fix.** In `_StagingNonceStore.commit`, return False when any `inner.remember` returns False. In `open_sealed`, raise `DeliveryError` (NONCE_REPLAY) on that result before calling `decapsulate`.

If single-open is intended at the node, `SealedManager.open_sealed` must pass the engine's durable store under a distinct key and not `MemoryNonceStore()`.

## 27. verify_envelope never ties the keyset it trusts to the attested keyset commitment: the KEY_NOT_IN_KEYSET commitment check compares two declared strings

Severity low, PLAUSIBLE. `protocol/wwaa_core/wwap/envelope.py:305`.

**Verifier's reasoning.** The gap is in the code as reported, but no production caller can reach the scenario.

`verify_envelope` validates `snapshot.keyset` (`envelope.py:300`) and uses its `delegate_key_ids` (`envelope.py:311`). It never computes `keyset_commitment_for(keyset)`. A grep shows that function is defined and exported but has no caller in `protocol/`. `keyset.account_id` is not compared with the policy state either. The `Keyset` record's own docstring says the commitment is that object's digest (`wwaa_core/types/auth.py:271`), so the link is defined and simply not checked at the border.

All three production snapshot builders take policy state, keyset and keys from one source:
- `ReplicaMetadata.envelope_snapshot` (`ledger_node/sequencer/translation.py:268-279`). The ledger keeps the two in step: `translation.py:1610-1615` checks the hash on a policy update, `:1692` computes it on rebind, and `apply_policy_plan_metadata` (`:1806-1808`) writes them together.
- `Genesis.envelope_snapshot` (`bootstrap/genesis.py:561-571`).
- `get_peer_envelope_snapshot` (`agent_node/runtime/status.py:181-205`), which copies one ledger status response.

So a snapshot with an attested policy state and a different keyset is not constructed anywhere. This is a dead check, as the reviewer says.

`tests/protocol/wwap/test_envelope.py::test_key_absent_from_the_snapshot_keyset_is_denied` only removes a key; no test adds one under an unchanged commitment.

**Shortest scenario.** Library only: call `verify_envelope` with `AccountSnapshot(policy_state=P, keyset=K', keys={X: ...})`, where P commits to keyset K and K' lists an extra key X. An envelope signed by X naming P's public commitment gets ALLOW.

No production caller builds such a snapshot.

**Smallest fix.** In `verify_envelope`, after line 300, add: `if keyset_commitment_for(keyset) != policy['keyset_commitment'] or keyset['account_id'] != policy['account_id']: return _deny(ReasonCode.KEY_NOT_IN_KEYSET, operation_id)`.

Do not compare `keyset.policy_epoch`: an epoch bump without a keyset change legitimately leaves it behind (`translation.py:1627-1634`).

## 28. An envelope naming a policy epoch above the snapshot's is answered DENY POLICY_EPOCH_SUPERSEDED, a final rejection decided from a snapshot that is behind

Severity low, PLAUSIBLE. `protocol/wwaa_core/wwap/envelope.py:303`.

**Verifier's reasoning.** The library behaviour is as reported, but I could not reach it from a production caller.

`envelope.py:303-304` is a single inequality. An envelope epoch above the snapshot's gets the same final DENY and reason as one below it. The isolated signer answers the same condition with INDETERMINATE STATUS_WATERMARK_STALE (`daemon/server.py:690-703`).

Neither production border holds a non-stale snapshot that is behind the sender:
- **Ledger:** `translation.py:590-608` verifies against its own authoritative state. An envelope above that epoch is not yet valid, not evidence of a stale view.
- **Node:** `get_peer_envelope_snapshot` fetches the sender's status from the ledger at verification time for every inbound envelope (`agent_node/runtime/status.py:198`) and applies `is_watermark_stale`. When the follower is paused it sets `stale=True` (`status.py:183-193`), which gives INDETERMINATE.
- **Sender:** it cannot sign ahead of the ledger. The gate takes the epoch from ledger status, and the signer refuses a context below its own epoch.

So the fresh-but-behind snapshot of the scenario does not arise as built; it would need a cached or replicated status source that does not exist. If it did arise, nothing would be admitted. The only effect is a wrongly final refusal with a misleading reason.

`test_fresh_snapshot_with_a_newer_epoch_is_superseded` covers only the snapshot being newer.

**Shortest scenario.** Library only: `verify_envelope(envelope with ctx.policy_epoch '2', snapshot with policy_epoch '1' and stale=False)` returns DENY POLICY_EPOCH_SUPERSEDED with no sub-state.

Not reachable from `border_intake.handle_envelope` (fresh status fetched per envelope, `status.py:198`) or from the ledger's own border.

**Smallest fix.** In `verify_envelope`, split the comparison. Envelope epoch below the snapshot's stays `_deny(POLICY_EPOCH_SUPERSEDED)`. Envelope epoch above it returns `_stop(ReasonCode.STATUS_WATERMARK_STALE, operation_id)`, which is INDETERMINATE with sub-state STALE.

## 29. const fields compare with ==, so JSON true satisfies wwap.envelope v = 1; v is outside the signature, giving every signed envelope a second accepted encoding with a different object digest

Severity low, CONFIRMED. `protocol/wwaa_core/types/model.py:244`.

**Verifier's reasoning.** Confirmed by reading; the type-level defect is deterministic, and the third-party form of the scenario needs more than the reviewer implies.

- `_validate_kind` for `const` is `if value != args['value']` and returns the input value (`model.py:243-246`). Python `True != 1` is False, so `"v": true` passes `const('v', 1)` (`commerce.py:959`) and the validated body keeps `True`.
- By contrast, `int` and `bool` fields use `type(value) is` checks (`model.py:251-256`).
- The signed context binds only the typed payload digest. `att` is `digest=False` (`commerce.py:962`), and `schema`, `v` and `type` are not context fields. `verify_envelope` never looks at `v` after validation, so the signature and nonce checks are unchanged and it answers ALLOW.
- The ledger route accepts it: `WireEnvelope` is `dict[str, Any]` plus `dumps` and `validate` (`ledger_node/contract.py:130-158`).
- Digests then differ: `record_digest('wwap.envelope', validated_env)` at `translation.py:856` and the request digest at `service.py:1271` are computed over a body containing `true`.

The nonce store still blocks a second admission, so there is no double effect; the result is a second accepted encoding with a different object digest.

For a third party to deliver the altered form first, it must hold the envelope before the ledger has consumed its nonce. For ledger-bound envelopes that means an on-path position, which is a documented limit. The sender itself can always do it.

The only other numeric const is `verify.request` `v` (`wwaa_core/types/verify.py:85`). Floats are rejected by the canonical encoder, so `true` is the only alias.

`test_every_leaf_tamper_is_rejected` mutates ints with `+ 1` (`tests/protocol/wwap/test_envelope.py:116-117`). That gives `v = 2`, a SchemaError the test skips. A boolean is never tried.

**Shortest scenario.** 1. Take any validly signed envelope E, for example a `terms` envelope from Sam.
2. Present it to `POST /ledger/v1/ops` with `"v": true` before the `v: 1` form has been admitted. Sam can do this himself; a third party needs to be on the path.
3. `validate` passes and `verify_envelope` returns ALLOW with the same signature.
4. The holds are opened with `dispatch_digest` = digest of the `v: true` body, which differs from the digest of the bytes Sam's node stored as `dispatched_envelope`.
5. Re-sending the `v: 1` form under the same operation id gets 409 "reused with a different body".

**Smallest fix.** In `_validate_kind` (`model.py:243-246`), compare type as well as value: `if type(value) is not type(args['value']) or value != args['value']: raise SchemaError(...)`.

## 30. New draft keys hold_id, amount, evidence_digest and disposition_digest pass validation and are ALLOWed without any check

Severity low, PLAUSIBLE. `protocol/wwaa_core/broker/gate.py:486`.

**Verifier's reasoning.** At the gate's own interface the claim holds: validate('draft_intent') accepts the four optional keys (protocol/wwaa_core/types/auth.py:357-360), gate.py reads only term_cid (486), app_terms (516) and in_reply_to (736), and the draft digest covering the unread keys becomes action_intent.payload_digest (731).

It is not reachable from production, and I downgrade it to low. The only caller of evaluate() is GateRunner.evaluate_only, which builds the wire draft in _to_wire_draft (agent_node/runtime/gate_runner.py:255-259) from exactly three keys. The API model DraftProposedParams (agent_node/api_contract.py:477-482) is a closed model (extra='forbid', api_contract.py:184), so a draft naming hold_id or amount is rejected before the gate. The other caller path (runtime/sealed.py:108-117) builds the same closed model. The reviewer noted this guard, and the record docstring (auth.py:336-339) states the gate does not read the keys yet.

Variant B (TRANSFER with term_cid null gives amount 0 and ALLOW) is reachable but is not this defect: the node cannot carry an amount for it, the ALLOW produces only a generic dispatch.envelope to the peer border (gate_runner.py:1115-1118), and no ledger path moves value on it.

It becomes live the moment a later package adds the keys to DraftProposedParams before the gate reads them.

Tests: nothing under tests/protocol/gate builds a draft with these keys; tests/protocol/contracts/test_amendment3.py checks record shape only.

**Shortest scenario.** Library level only: evaluate({PAY_HOLD, proposed_params {term_cid T, in_reply_to null, app_terms null, amount '999000000000', hold_id 'h-not-in-terms'}}, snapshot with T pinned at 500 and cap 600) returns ALLOW with a 500 reservation. Through the node the same body fails the closed request model and never reaches the gate.

**Smallest fix.** In gate._evaluate_inner step 8, add UNTYPED_PROPOSAL when proposed_params contains hold_id, amount, evidence_digest or disposition_digest, until each is checked against the pinned terms (hold_id in terms.holds, amount equal to the resolved amount).

## Refuted

- execution_domain_digest in a mandate's signed context is never compared with the local domain (`protocol/wwaa_core/mandates/verify.py:496`). The field is indeed never compared directly on the mandate path, but the scenario cannot occur: its step 1 ('both at policy epoch 1 with the same active policy root') is impossible.

Guard: the genesis policy root is derived from the execution domain digest (_derive_policy_root, protocol/wwaa_services/bootstrap/genesis.py:265-281, called at 798-804), and the genesis loader rejects any other value (genesis.py:1414-1422 and 1432). Two domains with different execution_domain_digest therefore have different active_policy_root for the same account and keys.

Every mandate copies that root into body

## What the reviewers checked and found sound

- Integration status: no service imports wwaa_core.spine or wwaa_core.spine_bom yet (protocol/wwaa_services/agent_node holds contract modules only), so the memory findings are library-level and their call paths are the Store and spine_bom public API. Reviewed at HEAD 8aa31b4 (amendment 3 landed during the review; no file in this component changed except the additive types/spine.py records).
- Ingress into privileged classes (live store): sound. capture() hard-codes spine_class EPISODES and source_episode_digest null; request_promotion refuses an Episodes target and a non-Episode source; _insert_revision is reached only from capture, commit_promotion and from_export; no constructor or default argument writes another class. from_export is the exception and is reported.
- Decision and approval binding (live store): sound apart from the clock and identity findings. The decision signature covers decision_id, target_revision_digest, expected_head_digest, spine_class, outcome and owner_approval_digest. The target revision id commits to class, object id, payload digest, source Episode and supersedes = expected head, so an approval or decision cannot be reused for another revision, class or head. A Procedures PROMOTE is refused without owner_approval and owner_signature, and the approval must hash to the digest the decision names. The decisions primary key makes each request single-use.
- Current adjudicator key: the store verifies against the KeySnapshot its caller passes (the adjudicator key must be in that keyset, the cold root must match, the tenant must equal the snapshot account) and keeps no record of the highest epoch seen. Whether the snapshot is current is the caller's duty and cannot be judged until a node exists.
- Compare-and-set: sound. The head check, decision insert, revision insert, head update (WHERE revision_id AND head_seq) and events run in one BEGIN IMMEDIATE transaction under an RLock with rollback on any exception. Of two promotions for the same head, the second gets HeadConflict (test_compare_and_set_conflict). Not reported: request_promotion reads the source status outside the write transaction (store.py:336-340), so two concurrent requests for one Episode can both be recorded; each still needs its own adjudicator signature.
- Status derivation: sound. There is no status column; derive_status folds events and the immutable header link. An Episode becomes PROMOTED only through a PROMOTED event whose subject header names it, and only commit_promotion appends that event in the live store. The stored heads table is the one stored value, covered in the verify_chain finding.
- Hash chain: verify_chain recomputes every event digest and predecessor link from stored bodies and re-derives every revision id and payload digest. It detects a deleted middle event, a reordered pair, and a modified header or payload (tests exist for each). The truncated tail and unanchored head are reported.
- Injection and encoding: sound. Every SQL statement uses bound parameters; the only concatenation joins fixed clause strings (store.py:532-535). Digest preimages are RFC 8785 bytes under a per-type tag. No path is built from Episode content.
- BOM binding and digest: sound. Artifact, dependency and revoked references must be s512 revision digests (not heads). verify re-reads each revision as of the declared position and compares the digest and the status at that position. The manifest digest covers the whole canonical body including every dependency, status and extension field, and a tampered digest is refused. The spine_bom package contains no payment logic; the ledger's settle path additionally requires a registered royalty policy and a matching use receipt (ledger_node/sequencer/translation.py:1093-1108), so a BOM edge alone pays nothing.
- Public-record reader: sound. Exact field sets per record, suite fixed per role (128f delegate and adjudicator, FrodoKEM, 128s cold roots, validator suite from the profile), exact public-key length with secret-length refusal, key id recomputed. A validator's record must name the id of the directory it is mounted at, so validator-2 cannot claim to be validator-1. Signer and cold-device records are identified by mount path only. Key ids are globally unique across all holders, so two holders supplying the same key are refused. Symlinks, extra files and non-canonical JSON are refused.
- Genesis build and loaders: sound. Output is deterministic (sorted, canonical; the CLI test compares bytes) and an existing differing file is not replaced. validate_genesis repeats the secret-name scan and the exact-length check, and recomputes the validator-set digest, execution domain, checkpoint anchor, keyset commitment, policy root, bond-terms and payload digests. Duplicate validator ids and key ids, a missing cold root and runtime/account binding mismatches raise GenesisError; system accounts refuse gate_snapshot and envelope_snapshot; unknown accounts and nodes raise KeyError. Not reported: the loader does not repeat the cross-account key-uniqueness check the reader enforces, which matters only to someone who can already rewrite genesis.json.
- Stale snapshot helper: envelope_snapshot(stale=True) is called only from tests/protocol/bootstrap/test_genesis.py, and a stale snapshot makes verify_envelope stop with STATUS_WATERMARK_STALE. No service calls gate_snapshot or envelope_snapshot.
- Demo hooks: off by default (compose passes ${WWAA_DEMO_HOOKS:-0}; services enable only on exactly "1"; the bootstrap flag comes from the environment or CLI only). No request path sets the flag. Bootstrap also accepts true/yes/on, which can only show hooks as on while they are off. Not reported: seed extra_delegates[].demo_only is parsed (seed.py:669) but never read, so the red-team key k_old is enrolled as a delegate of sam whenever its public record exists; the enrolment itself is the documented attack-3 design.
- Method: every conclusion comes from reading source, tests and deploy files; nothing was executed, because test, container and network commands were off limits for this review.
- Signer and cold device socket boundary: peer uid read with SO_PEERCRED on every accepted connection before any byte is read, refused when credentials are unavailable or the uid is not listed (isolated_signer/daemon/server.py:257-271, cold_device/daemon/server.py:196-209); the peer-uid test covers it.
- Frame parsing: 4-byte length, zero and over 256 KiB refused, one request per connection, read timeout, strict canonical JSON, unknown fields and non-canonical bytes refused. No raw-bytes signing path exists: every signature is over the canonical signed context after the payload digest is recomputed from the typed payload (server.py:793, 822).
- Per-socket operation sets and purpose allow-list: admit() requires purpose equal to the operation's purpose and allowed for the key role; KEM_DECAPSULATE only on the KEM socket, adjudicator operations only on the adjudicator socket; account and suite binding checked on every signing call.
- Policy epoch fence: durable, compared for equality, lower epoch refused as superseded, higher epoch refused without signing; APPLY_POLICY_UPDATE uses compare-and-set and persists state before signing the acknowledgement; survives restart (when a cold root is pinned).
- Secret key custody: keys generated in process, written 0600 in a 0700 directory through exclusive temp files, mode re-checked on load, repr redacted, public export holds public records only; no secret bytes in responses, audit lines, statistics or error text (leak test).
- KEM decapsulation: ciphertext must equal the one in the access.release, recipient must be the signer's own account, envelope signature verified first. Residual, not raised: the sender key is supplied by the caller and the envelope validity window is not checked; the node is the intended holder of the shared secret by design.
- Signer audit log: hash chained, appended and fsynced before the response is written, so no signature is released without a line, and a failed append yields no response. Residual notes: non-signing operations are logged with result SIGNED (count by operation), a timed-out connection increments the connection counter without a line, and a torn final line blocks restart (fails closed).
- Health checks read the ready file and stat the sockets and never connect to them, consistent with ruling 10.
- crypto_pq: exact key, signature and ciphertext lengths checked before liboqs, context string always bound, verify never raises, sealed-box KDF length-prefixes all inputs and binds the KEM ciphertext and caller binding, single-use key with fixed nonce, uniform open error; self-test checks mechanism names, sizes, round trip, tamper, wrong context and exits non-zero before any socket or key exists. No defect found.
- Console web boundary: Host allow-list, exact Origin required on all state-changing methods (null, missing and foreign refused) before a session is created, per-session CSRF token compared in constant time, cookie HttpOnly and SameSite=Strict, CSP with no scripts and form-action self, frame denial, nosniff, same-origin referrer, no-store; all state changes are POST only.
- No application-supplied text or link reaches the approval page: the untrusted app label and query parameters are ignored, the only redirect goes to /approve/<validated digest>, autoescape is on and values are wrapped in bdi (hostile-text test).
- Console approval code: generated with the secrets module (40 bits), bound in memory to session, request digest and payload digest, constant-time compare, consumed only on success, reuse on another request refused, never logged; handlers run serially so two POSTs cannot both succeed. There is no attempt limit or lifetime, judged not exploitable given the Origin, CSRF and session requirements.
- Mandate, epoch-bump and rebind cards: payload strictly parsed, schema validated, re-canonicalised byte for byte, digest recomputed; summary cross-checked against the signed bytes and displayed values taken from the payload; exponent pinned for known assets. Action approvals carried as a full action_intent are cross-checked the same way.
- Cold device signing path: owner key looked up by account, context account must equal the owner, 128s suite and purpose allow-list enforced, payload digest recomputed, used-code digest persisted before the response, per-owner counters, keys 0600.
- Console use of the cold signature: self-verified against the ledger-attested or genesis cold-root key before use; a stale ledger watermark or missing logical clock fails closed on GET and POST (tests).
- Method: read-only review by reading code and tests; nothing was executed. The agent node exists only as contract files (protocol/wwaa_services/agent_node/*_contract.py), so the only live callers of the WWAP library are the ledger sequencer and the test suites; node-side reachability is stated as not established where it matters. Files under protocol/wwaa_core/types/ and protocol/wwaa_core/dst.py were being changed during the review (contract amendment 3); cited line numbers were re-checked at the end.
- verify_envelope check order (sound apart from the findings): ledger_epoch must be a real int; strict parse and wwap.envelope validation, which validates the payload against its type; stale snapshot gives INDETERMINATE before anything else; exactly one signature block; payload digest recomputed from the carried payload under the type's tag; audience; inclusive window on both ends; account id, policy epoch, keyset commitment string and purpose; key id in the snapshot keyset's delegate list and recomputed from the key record; alg and suite; SLH-DSA verify over dumps(ctx) with the fixed context string wwaa-poc/v1; then one atomic nonce_store.remember. Every refusal carries a reason code. Malformed input raises SchemaError, CanonicalError or TypeError and never yields a result, and both callers (open_sealed, the ledger) test 'decision is ALLOW and envelope is not None'.
- Optional parameters: verify_envelope and open_sealed have no defaulted check switches (snapshot, audience, ledger_epoch, nonce_store are all required keywords). verify_cosigned's declared_slots=None only narrows to the named slot. The default-off switches are in the ledger wrapper (co-signature finding).
- Nonce handling: recorded only after the signature verifies, keyed (key id, nonce); MemoryNonceStore.remember is atomic under a lock. Tests confirm that wrong audience, early, expired, bad signature and stale snapshot do not consume the nonce. The ledger's nonce set lives on cloned metadata and is promoted only with the block.
- Fields verify_envelope does not compare, for the node author: ctx.execution_domain_digest, ctx.authority_id and ctx.writer_fence. The ledger checks the execution domain and the fence itself before calling (translation.py:588-602); CONTRACTS.md lists the execution-domain preimage as an open question. A node border using verify_envelope or open_sealed alone gets none of the three. BorderResult.operation_id on a DENY comes from the unauthenticated context.
- Attachments outside the digest: adding, removing or reordering blocks is stopped by the exactly-one rule; a block taken from another envelope fails the payload digest, audience or nonce check; re-signing the same payload as another account is simply that account sending it. Type binding is sound: the payload digest uses a per-type registered tag and each record carries its schema constant, so a signature over one record type cannot be presented as another.
- Payload cap: 131,072 canonical bytes, enforced inside validate before any signature verification, after the parse (8 MiB cap in loads_strict) and one canonicalisation. The boundary test at 131,072 / 131,073 exists. HTTP body limits are a documented known weakness.
- Digest and domain separation (dst.py, canonical.py): SHAKE256 with a one-byte length-prefixed registered tag, object_digest refuses unregistered types, text form is strict lower-case, hex is lower-case only, signature bytes are excluded from ids through digest=False. No defect found.
- Terms: term_cid is the object digest of the whole validated terms record including app_terms (opaque body canonicalised, key order irrelevant, any change moves the id; mutation tests exist). pin() is a pure function: it verifies no signature and no expiry, keeps no store, and makes no claim to. quote_binds and acceptance_binds compare digests only; quote.expires_at, acceptance.max_total and asset/exponent agreement are not checked there and no docstring says they are. PinnedTerms is a frozen dataclass around mutable dicts.
- operation_id_for_draft: hex of the object digest of the whole validated draft_intent, so it is deterministic, a byte-identical retry maps to the same id, and any change (recipient, term_cid, proposal_id, the amendment-3 amount field) gives another id. It has no account or node input, so ids are one global namespace at the ledger (see the wrapper-id finding). The gate does not use this function: it takes snapshot.operation_id or falls back to the application's proposal_id (gate.py:384), which belongs to the gate review.
- State machine: 14 edges, terminal stages have no exits, EXPIRE and DENY are illegal after dispatch. The table itself allows UNKNOWN to CONFIRMED or DISPATCHED through apply_event with no evidence; reconcile() is the only guard and is the subject of a finding. EffectTable.admit is get-then-set without a lock but has no caller outside tests.
- verify_cosigned: requires exactly the two declared, different key ids; the same signature twice or two signatures by one key give COSIGN_SAME_KEY; a third valid signer gives COSIGN_MISSING; each block must carry purpose WWAP_ENVELOPE and the statement digest; public keys come from the caller's map. Whether the two keys belong to two accounts is not knowable here; the ledger wrapper checks distinct accounts and keyset membership (translation.py:685-698). Key ids are not recomputed from the key records in this function.
- Sealed delivery: the sender's envelope signature covers the KEM ciphertext, AEAD ciphertext and the recipient/sender ids through the access.release payload digest; the KDF is tagged wwaa-poc/v1/sealed.kdf with length-prefixed suite, shared secret, KEM ciphertext and a binding digest of {operation_id, recipient_key_id, term_cid}, and the binding is also the AEAD associated data; the fixed nonce is safe because each seal() makes a fresh encapsulation and the key depends on the KEM ciphertext; open_with_shared_secret raises one uniform error; a box sealed for another recipient key, operation or terms does not open (tests exist). The signature is checked before decapsulation is requested.
- Sealed delivery, not reported as findings: the sender is not in the KDF or the associated data (the module docstring says so), and open_sealed has no expected-sender parameter, so an enrolled party holding the ciphertext can re-sign it under its own account with a fresh nonce and the recipient opens it again if the caller supplies that party's snapshot; the party learns nothing. A wrong operation id is told apart from a wrong terms id or recipient key by whether the nonce was consumed. A decapsulate() failure after commit (signer unavailable) burns the envelope; the docstring states that the nonce is stored before the request. seal_to_recipient does not check that recipient_key_id is the id of the public key it encrypts to. The signer's own decapsulation checks (sender_key supplied by the node, either of two payload digests accepted, server.py:1146) belong to the signer review.
- Method: read-only review at current HEAD (amendment 3 / ruling 13 and later merges landed during the review; gate.py, mandates/verify.py and broker/stateless.py were unchanged by them and line numbers were re-checked). No tests, containers or network were used; one stdlib-only probe of the amount regex and json edge cases was run outside the repository.
- Draft field to mandate field map: action_kind -> allowed_actions; purpose -> purpose_rules; data_scope -> subset of data_scope; recipient_authority_id -> recipient_rules (label only, finding 1) and audience via audience_permits; term_cid -> caller's pinned terms with digest recomputed; app_terms -> digest-compared to the pinned app_terms; expires_at -> ledger clock, and the signed expiry is min(draft, mandate, pinned terms). Unchecked and reaching signed bytes: in_reply_to (copied to prior_binding_digest), source_manifest_digest (documented as node-overwritten), proposal_id, and the four amendment-3 keys (finding 5).
- Strict amount and index parsing: sound. Regex is applied with fullmatch on str only; no sign, leading zero, whitespace, trailing newline, empty string, non-ASCII digits or more than 20 digits; bool and float rejected by type checks; unknown fields rejected at every level.
- Canonical JSON: sound. loads_strict rejects duplicate keys at any depth, floats, exponents, NaN/Infinity, BOM, lone surrogates, out-of-range integers and (in gate mode) any non-canonical byte string; the gate's signed_context_bytes are dumps() of the validated record and the signer's re-serialisation is byte-identical. Note: a deeply nested byte draft raises RecursionError, which the outer handler turns into INDETERMINATE VERIFICATION_UNAVAILABLE rather than DENY UNTYPED_PROPOSAL; fail-closed, not reported as a finding.
- Asset id comparison: sound. Cap lookup is an exact string key lookup on the terms' asset id; an asset absent from per_asset_limits gives BUDGET_EXCEEDED, and BudgetKey includes the asset so one asset's spend never offsets another's.
- Total cap with in-flight: sound. remaining = limit - spent - in_flight; reserve() re-checks under the same rule and raises BUDGET_EXCEEDED; confirm/release never reset spent. Fees are checked per action against fee_limits only and are not counted toward the cap; the ledger does not charge terms fee lines today, so not reported.
- Closed action registry: sound. action_kind is a closed enum; an unknown kind is DENY UNTYPED_PROPOSAL; a kind not in allowed_actions is DENY ACTION_NOT_IN_MANDATE. Zero-value kinds without terms reserve 0; with terms they are over-charged (finding 6).
- AI_TRAINING / REDISTRIBUTE: sound. Default-deny GRANT_RESTRICTED runs in _check_rights independent of amount and budget; an explicit grant is required from every supplied grant, and a deny or consult-only grant wins.
- Epoch, expiry and key freshness: sound. Stale or missing watermark and missing account state give INDETERMINATE; mandate policy epoch or policy root different from the snapshot gives DENY POLICY_EPOCH_SUPERSEDED; expired or not-yet-valid mandate and expired pinned terms give DENY MANDATE_EXPIRED (expiry is exclusive, stricter than the envelope border's inclusive window); a child signed by a key outside the current keyset gives KEY_NOT_IN_KEYSET; root not signed by the keyset's cold root, or with the wrong suite, gives MANDATE_ISSUER_NOT_COLD_ROOT. DENY reasons take precedence over INDETERMINATE.
- Exception paths: sound. evaluate() wraps everything in except Exception -> INDETERMINATE; _finalize_allow is reached only with an empty reason list; GateDecision.check enforces a reason on every non-ALLOW; no path falls through to ALLOW on an error or a missing optional input other than those reported.
- Attenuation of body fields: sound for principal, parent digest, depth, actions, recipients, purposes, data scope, tool bindings, audience narrowing, per-asset and fee caps, expiry, window, policy digest, budget authority, refund rule and pinned procedure/runtime/challenge. Not covered by it: per_action_limits in the body (finding 2); status_reference is never read anywhere.
- Mandate signature verification: sound apart from findings 4 and 7. Suite is taken from the enrolled key record, signature length and purpose are checked, payload digest is recomputed, issuer_key_id must equal the signing key, and ctx.account_id must equal the principal.
- Decision-to-signer binding: the ALLOW output chain is consistent (signed.context -> dispatch.envelope digest -> authorization -> action_intent -> draft digest and term_cid). Observation, not a finding in this component: the bytes the ledger accepts for a hold-open are a WWAP_ENVELOPE-purpose context over the terms record, which the signer signs without any recheck, and no code verifies a DISPATCH-purpose signature; linking a gate ALLOW to that envelope is left to the unwritten agent node.
- Snapshot construction: genesis gate_snapshot and the ledger status route produce consistent policy state, keyset, keys and bindings; the sequencer rolls each policy state's checkpoint_digest forward every finalised block, so the watermark anchor matches (an initial suspicion of permanent INDETERMINATE was refuted). Note: when ledger_epoch and watermark.observed_epoch are taken from the same status response, as the only existing caller test does, the age test is always 0, so staleness depends on the future node supplying an independent clock.
- Reason codes: none found that reveal mandate contents beyond the category of the failed check; every stop carries at least one code. The only misleading code found is BUDGET_EXCEEDED for zero-value kinds (finding 6).

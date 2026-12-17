## Appendix D - Keys, isolated signer, broker gate and policy epochs

**D.1 Keys** (demo-only; liboqs ids `SLH_DSA_PURE_SHAKE_128S`, `_128F`, `FrodoKEM-640-SHAKE`)

| Key | Algorithm | Volume: sole mount | Use |
|---|---|---|---|
| Cold root per owner (sam, alex, maya) | 128s [brief] | `cold-<owner>`: owner-console cold-device process | root mandates, policy updates, approvals |
| Hot delegate per node | 128f [brief] | `signer-<p>-keys`: `<p>-signer` | dispatch and WWAP envelopes, child mandates |
| Adjudicator per node | 128f [brief] | same, own socket | promotion records [spec p.87] |
| KEM pair per node | FrodoKEM-640-SHAKE [brief] | same | door-code unseal |
| Validators 1..3 | 128s [brief] | `val-<i>-keys`: validator-i | checkpoints |
| Sequencer, watchtower | 128f [poc] | `seq-keys`, `wt-keys` | acks, alerts |
| Trust bundle (public) | - | `trust`: read-only, protocol containers only | pinned roots, validator set, genesis policy |

nomad-node has no cold root; sam's cold root rebinds it in Act 3 [spec p.370].

**D.2 Ceremony** [poc]: one-shot `key-ceremony` (`network_mode: none`), gated by `service_completed_successfully`.
- Generates keys at run time, never at build; idempotent.
- Cold roots sign genesis `account_policy_state` epoch 1 [spec p.576]; writes `trust/genesis.json` with `demo_only: true`.
- A boundary test scans repo and images for key material.
- `WWAA_REDTEAM_LEAK=guest-hot` copies one hot key to `redteam-fixtures` (scenarios only). The signer has no export, so the leak is staged and labelled.

**D.3 Isolated signer** [poc]: AF_UNIX stream; frame = 4-byte big-endian length + JCS JSON, max 256 KiB; one request per connection.

| Socket | Request types (none takes raw bytes) |
|---|---|
| `delegate.sock` | `SIGN_DISPATCH`, `SIGN_WWAP_ENVELOPE` (declared types), `SIGN_CHILD_MANDATE`, `PREPARE_ROTATION`, `APPLY_POLICY_UPDATE` |
| `adjudicator.sock` | `SIGN_PROMOTION` |
| `kem.sock` | `KEM_UNSEAL` |
| all | `GET_PUBLIC`, `GET_STATS` (uncounted) |

- Request: `{v, req_id, type, object, evidence{mandate_chain, approval, policy_head}}`.
- Response: `{req_id, result: SIGNED|REFUSED|INDETERMINATE, code, key_id, signed_digest, signature, audit_seq}`.
- Signature covers auth context M [spec p.443].

Checks repeated before signing (stateless apart from an epoch high-water mark):
1. `SO_PEERCRED` uid equals node uid; strict schema; type on the socket allowlist.
2. Recompute SHAKE256-512 digests of action_intent, authorization, envelope [CLI-008 p.367].
3. Mandate chain rooted in the pinned cold root; D.5 subset rules; leaf delegate is this key.
4. Action, recipient, purpose in scope; all-in amount and fees within per-operation caps.
5. Fence epoch equals pinned head; mandate `policy_digest` equals active root; expiries.
6. Approval or Procedures promotion: cold-root signature over the exact digest; promotion also binds expected head and idempotency key [spec p.87].

- **Audit:** `audit-<p>`, append-only hash-chained JSONL `{seq, type, req_digest, result, code, prev}`, served read-only by the inspector. The injection test asserts no new line.
- **Hardening:** `network_mode: none`, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, uid 10001, socket group 10020 held only by the node broker process. Sockets sit on named volumes (macOS bind mounts cannot carry them).

**D.4 Broker gate** [spec p.555]: ALLOW, DENY or INDETERMINATE; both non-ALLOW stop [RGT-012 p.110]

| Step | PoC rule | Non-ALLOW |
|---|---|---|
| claim | unique (principal, operation key) | DENY on reuse with another digest |
| parse | strict DraftIntent schema; node sets source labels [p.367] | DENY |
| terms | retained bytes hash to term_cid; no unknown critical extension [p.369] | DENY |
| freeze | canonical action_intent | - |
| authorize | chain, scope, rights | DENY; approvable adds approval_request(intent digest) |
| reserve | D.6, one `BEGIN IMMEDIATE` | DENY; pending is INDETERMINATE |
| recheck | epoch statement age, writer fence, expiry | INDETERMINATE |
| sign, outbox | first socket connect | - |

**D.5 Mandate**: 19 fields [spec p.555] plus `x_poc_attenuation{parent_mandate_digest, depth_remaining, issuer_key_id}`.
- Beyond v5.3 [poc]: the spec attenuates rights grants (RGT-005, RGT-007 pp.108-109), not client mandates.
- Child within parent everywhere:
  - subset: actions, recipients, purposes, data scope, tools;
  - no greater: limits, fees, expiry;
  - equal: `policy_digest`, `budget_authority_id`, refund rule;
  - depth: parent minus 1, per branch.
- Several grants intersect: any DENY wins, else any INDETERMINATE.

**D.6 Budget**: `available = cap - settled - held - UNKNOWN - reserved - carry_buffer [brief] - fee ceilings` [CLI-007 p.367].
- Keyed by (principal, budget_authority_id, asset, window), never by key, client or mandate id.
- Carried in the bundle; restored only by the refund rule; disputed slices stay counted.
- Ledger rechecks at effect time [FLW-010 p.431].

**D.7 Owner-scoped epoch kill switch** [CRY-026 p.447]
1. `PREPARE_ROTATION` returns a new hot public key.
2. Owner console builds `{stable_account_anchor, expected_policy_epoch n, policy_epoch n+1, active_policy_root, predecessor_update_digest}` [spec p.576]; cold root signs.
3. Ledger compare-and-swap on (anchor, n); the loser gets 409.
4. Signer pins the new head, activates the new key, erases the old.

Afterwards:
- Every border and the ledger reject epoch-n envelopes (`POLICY_EPOCH_STALE`) and the old key (`KEY_NOT_IN_KEYSET`).
- Old mandates die with their `policy_digest`; reissues keep `budget_authority_id`.
- Holds stay binding: accepted under a then-current epoch, untouched by the update, listed in the ack `unresolved_effects_digest` [CRY-033 p.449; CLI-019 p.370].
- A verifier whose newest verified checkpoint exceeds `max_status_age` returns INDETERMINATE, no effect [spec p.111].
- One account only; no network-wide switch [CRY-032 p.449].

**D.8 Owner console**: two processes, two uids.
- Web process builds the approval card only from validated action_intent bytes (recipient fingerprint, asset, maximum charge and fees, term_cid, expiry) and blocks ambiguous targets [CLI-011, CLI-012 p.368].
- Cold-device process reuses D.3 framing privately: `SIGN_ROOT_MANDATE`, `SIGN_POLICY_UPDATE`, `SIGN_APPROVAL`.

**Not protected** [spec p.366]:
- a bad purchase inside a valid mandate;
- host, Docker VM or kernel compromise;
- a compromised node spending up to per-operation caps (the signer cannot see the aggregate) or withholding a newer policy head;
- the ceremony seeing every key once;
- a cold device that is a process, not offline hardware;
- unencrypted keys at rest; side channels.

**OPEN RISKS**
- 128s signing is unmeasured: about 2.3 million SHAKE calls suggests 0.25 to 1 s each, so count cold-root and checkpoint signatures against 60 s.
- 600 KNC cannot cover booking 1 (400 + 100) then booking 2 (400) in one window: use exact-intent approval or a second mandate, never a reset.
- Current liboqs `FrodoKEM-640-SHAKE` is the salted variant (ciphertext 9,752 bytes): read sizes from the library and bake liboqs into images.
- Owner ids (sam, alex, maya) versus node ids (guest, host, maya, nomad) need one convention; the ledger must expose policy-update compare-and-swap and effect-time mandate recheck.
- The envelope-type allowlist and per-type signer checks need one shared schema before parallel work.

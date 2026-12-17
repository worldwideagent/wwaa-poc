# Contracts frozen by package 0B

Python in `wwaa_core.types` is the authority for wire records. JSON Schema under `protocol/schemas/` is a mirror and is weaker for opaque bodies and for a WWAP envelope payload. The contract modules `wwaa_core.canonical`, `dst`, `errors`, `actions` and `types` import only the standard library and `rfc8785`, and do not import `wwaa_ledger`. `wwaa_ledger` may import `wwaa_core`. Names that must match on both sides are locked by `tests/protocol/contracts/test_ledger.py`.

## Index

| Module | What it freezes |
|---|---|
| `wwaa_core.canonical` | `dumps`, `loads_strict`, amount and index strings, lower-case hex, 4-byte frames |
| `wwaa_core.dst` | `digest`, `digest_text`, `parse_digest_text`, `object_digest`, `tag_for`, `TAGS`, suite lengths, fixture asset |
| `wwaa_core.errors` | `Decision`, `SubState`, `Stage`, `ReasonCode`, `ApiErrorCode`, `DecisionError` |
| `wwaa_core.actions` | `ActionKind`, `is_namespaced_label` |
| `wwaa_core.types` | `validate`, `example_for`, `record_digest`, `REGISTRY`, `MANDATE_ALIASES` |
| `wwaa_core.types.signing` | `SignerOp`, `SignerResult`, `KeyRole`, `SignPurpose`, `admit`, allow-list |
| `wwaa_ledger.txtypes` | `LedgerOp`, `PAYLOAD_TYPE`, `account_ref`, `dispatch` |
| `wwaa_services.isolated_signer.protocol` | delegate, adjudicator and KEM sockets |
| `wwaa_services.cold_device.protocol` | cold-root socket, `admit_cold` |
| `wwaa_services.agent_node.ports` | `Port`, `register`, `call` |
| `protocol/schemas/wire/` | one JSON Schema per record |
| `protocol/schemas/registry/` | JSON mirrors of the closed sets, including `tags.v1.json` |

`record_digest` hashes a validated body after removing signature material. `object_digest` does not look inside the body; the caller strips signatures or calls `record_digest`.

A signer signs a canonical signed-context object whose `purpose` is allow-listed for that key. There is no raw-bytes signing call. `admit` does not sign.

`dispatch` calls a registered handler or raises `DispatchClosed`. It does not validate the payload. Callers validate `PAYLOAD_TYPE[op]` first.

## Where the notes disagreed

- Tag text is `wwaa-poc/v1/<type>` with a one-byte length prefix and no trailing NUL. Appendix B.2's `WWAA-POC/v1/<T>` plus NUL, and K2-02's `wwaa-poc/<type>/<major>`, lost. The mirror lives at `protocol/schemas/registry/tags.v1.json`; reference C1's path `protocol/schemas/tags.v1.json` lost.
- The signature preimage is JCS of the 14-field signed context (spec p.443) under the context string `wwaa-poc/v1`. Appendix B.1's `WWAA-POC/v1/sig` formula and the K2 signing-input formula lost. This package does not sign.
- `SubState` is `NEEDS_APPROVAL`, `PENDING`, `STALE`. C1's mapping of ALLOW onto DISPATCHED and CONFIRMED lost; those two are stages.
- `ActionKind` is the brief's seven names plus `OBSERVE`, `TRANSFER`, `QUOTE_OFFER`, `DELIVER_SEALED`, `HOLD_RELEASE`, `ATTEST`, `PUBLISH`, `EXPORT_STATE`, `DELEGATE`. Reference C3's gap names (`OFFER_PUBLISH`, `QUOTE_ISSUE`, `SEALED_DELIVER`, `COMPLETION_CLAIM`, `RESULT_SUBMIT`, `HOLD_INSTRUCT`) lost.
- Capabilities are `read`, `draft`, `ingest`, `sealed.open`. C1 and C3's `handler` lost.
- Socket operations use `SIGN_WWAP_ENVELOPE`, `SIGN_SPINE_DECISION`, `KEM_DECAPSULATE`. C3's `SIGN_PROMOTION_APPROVAL`, `SIGN_ENVELOPE`, `SIGN_PROMOTION` and `KEM_UNSEAL` lost. `GET_PUBLIC` and `GET_STATS` are on every socket, including the cold device.
- Reason spellings follow C1 section 9 after that note's superseded-spellings table. `EXTENSION_MISSING` is a PoC addition because C1 has no code for a missing node extension.
- A key id is `object_digest("key", key record)`. Review U-07's raw `suite_id || public_key` lost.
- Terms use the brief's flat `holds` list. Appendix B.4's nested payment and deposit holds, `all_in_total`, and `critical_extensions` lost. An unknown key fails validation.
- Hold instruction opcodes are `HOLD_SETTLE`, `HOLD_RELEASE`, `HOLD_REFUND_BREACH`. Appendix B.3's CAPTURE, RELEASE and REFUND survive only as `HOLD_OP_ALIASES`.
- Journal operations are the plan's list, including `HOLD_FREEZE_SLICE`. Appendix C.3's `HOLD_FREEZE`, `HOLD_LOCK` and `RIGHTS_FEE_SPLIT` lost.
- Decaying account kinds are `spendable`, `hold`, `lien`, `bond_free`, `bond_frozen`. Exempt names are `commons:collector`, `commons:reserve`, `issuer`, `suspense`. Appendix C.2's `carry_lien` and `dispute_reserve` lost.
- A posting is a direction (`CREDIT` or `DEBIT`) plus an unsigned amount string. Appendix C.1's signed integer units lost.
- The checkpoint body uses the spec p.464 names plus `validator_set_digest` and `threshold`. `status` in that body is `PROPOSED`. Appendix C.4's embedded signature list lost to the separate `validator.signature` record. `epoch` on the checkpoint is the log epoch, not an account policy epoch.
- A memory-event id is the ordinary object digest, with `prev_digest` inside the body. Appendix L.1's `H(tag, prev, JCS(body))` lost.
- SPINE materiality tokens are upper case, including `EXECUTION_ONLY`. Appendix L's lower-case hyphenated spelling lost.
- `dispute.disposition` is bilateral and conserves the held amount. Appendix B's adjudicator-only disposition lost.
- The brief's mandate name `epoch` maps to `policy_digest`, and `parent_mandate_sig` maps to `attenuation.parent_mandate_digest`. A root and a child are two types so they do not share a tag.
- `APPLY_POLICY_UPDATE` signs purpose `POLICY_ACK`. That purpose name is a PoC token.
- `DraftIntent` has nine fields. No note lists them; the set is a PoC reading of reference C3 and appendix Q.
- Merkle trees are built by `wwaa_core.merkle`: leaf prefix `0x00`, node prefix `0x01`, an unpaired rightmost node promoted, and a count-bound root under `wwaa-poc/v1/merkle.root`. `dst.py` publishes that tag and the prefixes. Consistency proofs are not in this PoC.
- `rfc8785` 0.1.4 does not escape U+2028 or U+2029. This PoC follows that library and does not rewrite the bytes.
- Strings are not normalised and are not rejected for failing Unicode normalisation form C. They pass through untouched (RFC 8785 section 3.1). Review U-08's NFC rejection lost. The RFC 8785 section 3.2.3 sorting example, which contains U+FB33, is valid.
- A lenient parse (`reject_noncanonical=False`) accepts `-0` and yields the integer 0, so `dumps` writes `0`. A strict parse (`reject_noncanonical=True`) rejects `-0` as a non-canonical byte string.
- `signature.block` does not enforce the SLH-DSA signature lengths. Those lengths are `dst.SUITES` for the crypto package. The sealed box does enforce the FrodoKEM ciphertext length (9752) and the 12-byte AEAD nonce.

## Amendment 1

Ruling 7. Additive, except the envelope payload cap and the required `observation_slot`. Examples of records whose fields did not change keep their canonical bytes. `ledger.checkpoint` is untouched.

- `wwap.envelope.payload` is at most 65,536 canonical bytes. That admits an `access.release` payload with a 9,752-byte ciphertext. Replaces the size workaround in `wwaa_core.wwap._pending_contract` (that shim asked for 262,144; the accepted cap is 65,536).
- Reason codes `PAYLOAD_DIGEST_MISMATCH`, `NOT_YET_VALID`, `VALIDITY_EXPIRED`, `NONCE_REPLAY`, `COSIGN_MISSING`, `COSIGN_SAME_KEY`, and `SLOT_MISMATCH` are border codes and deny-class at the gate. Replaces `PendingReason` in `wwaa_core.wwap._pending_contract`.
- `obs.statement.observation_slot` is required and uses the terms' label grammar. `equivocation.evidence` takes `slot_type` `checkpoint` (the default, and the previous field set) or `observation` (`subject_ref`, `role`, `kind`, purpose `WWAP_ENVELOPE`, either signature suite). A checkpoint slot accepts `slh-dsa-shake-128f` only with `signing_profile` `test-128f`. Replaces the `kind`-as-slot note in the envelope shim and the test-profile validator in `wwaa_ledger.evidence` once callers pass the new fields.
- `validator.signature` accepts `slh-dsa-shake-128f` only with `signing_profile` `test-128f`. Absent profile, or `production-128s`, still requires `slh-dsa-shake-128s` and does not add a `suite_id` check. Replaces the test-profile branch in `wwaa_ledger.quorum` once a test vote carries the marker.
- New records `compartment.manifest` (inline `compartment.leaf` objects, not a separate type) and `finalized.checkpoint` (`status` `ISSUED_FINAL`, required `signing_profile`, the proposed body, the manifest, and validator votes). Digest tag `compartment.manifest` is `wwaa-poc/v1/compartment.manifest`. Replaces the unbound dicts noted as CR-CHAIN-03 in `wwaa_ledger.checkpoint`.
- `auth.mandate` and `auth.child_mandate` gain optional `per_action_limits`: `action_kind`, `asset_id`, `max_amount` as an integer string. Omitted on existing documents. Replaces the wire gap in `wwaa_core.mandates._pending_contract`; the in-memory map helper remains until the gate reads the array.
- New record `rights.grant`: `resource_digest`, `allowed_actions`, `denied_actions`, `consult_only`, `requires_consented_quote`, `consented_quote_digest`. Replaces `RightsGrant` in `wwaa_core.broker._pending_contract`. The other classes in that file are not part of this amendment.
- `signer.request` gains optional `payload_type`, `payload`, `recheck_context`, `envelope`, `sender_key`, `policy_update`, `cold_root_signature`, `activate_pending_key`, `approval_code`, and `owner_approval_signature`, each only on the operations the daemons already allow. `payload_type` and `payload` are a pair; so are `policy_update` with `cold_root_signature`, and `envelope` with `sender_key` (the envelope type must be `access.release`). `recheck_context` follows the signer's closed object, including open maps and an integer or amount string. The signed message is still `m`. The daemons' per-operation presence rules are unchanged. `signer.response.stats` is an optional canonical object and does not freeze a key set, because the isolated signer and the cold device disagree. Replaces the shape checks in `isolated_signer.daemon._pending_contract` and `cold_device.daemon._pending_contract`; presence checks and both `stats` key checks remain.
- `spine.bom` revision ids accept a short ident or a full `s512:` id. Dependencies may carry `status` (`CAPTURED`, `PROMOTION_REQUESTED`, `PROMOTED`, `REJECTED`, `SUPERSEDED`). Optional `term_cid`, `mandate_id`, and integer-weighted `contributors`. When `contributors` is present, a procedure needs at least one and an answer has none. `spine.memory_event` adds `PROMOTION_REQUESTED`. Domain tags `spine.payload`, `signer.audit`, and `cold.approval_code` are registered. Replaces `spine._pending_contract` (`PROMOTION_REQUESTED`, `spine.payload`) and `spine_bom._pending_contract` (the extra fields and dependency status). `wwaa-poc/spine.event_export/1` is not registered.

## Amendment 2

Ruling 11. Additive, except the envelope payload cap. Examples of records whose fields did not change keep their canonical bytes. `ledger.checkpoint` is untouched.

- `wwap.envelope.payload` is at most 131,072 canonical bytes. A co-signed observation with two 17,088-byte signatures validates inside an envelope. 131,073 bytes is refused. This replaces the 65,536 cap from amendment 1. `tests/protocol/wwap/test_envelope.py` still pins 65,537 as refused; that package is updated after this one.
- Journal supplements are the records `ledger.supplement.hold_open` (free bond account, `default_action` of `release` or `settle`, and optional `budget_authority_id` with a positive `budget_cap`), `ledger.supplement.hold_settle` (`fee` and `weights` together, or neither), `ledger.supplement.hold_dispose` (the two principal awards; `payee_account` only when the payee award is not zero), `ledger.supplement.policy_update` (an `auth.policy_update` and `checkpoint_digest`), `ledger.supplement.bond_post` (claimant or default beneficiary, plus optional `loss_unit`, `cap_amount`, and `response_window_epochs` of at least 1), and `ledger.supplement.bond_slash` (optional `restitution`). Amounts and the response window are integer strings, which is the form the sequencer builds. The journal's apply-body projection still parses those strings to integers, and an empty settlement supplement is still projected to `{"fee": 0}` there. A bond-post claimant may be a commons account. Domain tags `ledger.apply-body`, `ledger.substate.balances`, `ledger.substate.holds`, `ledger.substate.bonds`, `ledger.substate.budgets`, `ledger.substate.policy`, `ledger.substate.log`, and `ledger.substate.root` are registered.
- A terms hold line may name `default_action` (`release` or `settle`) and `claim_window_epochs`. Omitting `default_action` means release. Omitting `claim_window_epochs` means no claim window. The terms example omits both and keeps its canonical bytes.
- `equivocation.evidence` gains optional `observation_slot`, using the same label grammar as `obs.statement.observation_slot`. An observation slot requires it. The checkpoint example omits it and keeps its canonical bytes.
- Domain tags `genesis`, `execution_domain`, `genesis.policy_root`, `genesis.checkpoint_anchor`, and `genesis.acceptance` are registered. The preimage of `execution_domain` is still the open question below. Bootstrap schema names and key filenames are not digest tags and are not registered.
- `signer.stats` freezes the isolated signer's counters, including `decapsulated_count`, `indeterminate_count`, `policy_epoch`, and `sockets`. `cold.stats` freezes the cold device's counters, including `signatures_by_owner`. `signer.response.stats` accepts exactly one of those shapes. The response example omits `stats` and keeps its canonical bytes.
- `account.policy_state` gains optional `update_digest`, the digest of the policy update that set the current epoch. An enrolled account's first policy epoch is 1, because genesis writes the update from epoch 0 to epoch 1. The example omits `update_digest` and keeps its canonical bytes.
- Evidence for a settlement is a `wwap.envelope`. The optional list of those envelopes belongs on the ledger operation request, which package 0S owns. This amendment adds no core record for that list, and the two-step registration the sequencer accepts today is unchanged here.

## Open questions

- The preimage of `execution_domain_digest` (mesh id, genesis checkpoint, asset registry) is not frozen. Callers supply the digest.
- `all_in_total` is outside `term_cid`. Which component computes it is open.
- A transaction balances per asset and exponent. Which account kind each operation may touch is the handler's job and is not frozen here.
- How a checkpoint epoch relates to an account policy epoch is not frozen.
- The domain tag `wwaa-poc/v1/sealed.kdf` is reserved. The KDF steps are not in this package.
- JSON Schema for an opaque body cannot repeat the float ban. Callers must use `loads_strict` before a schema tool.

# Contracts frozen by package 0B

Python in `wwaa_core` is the authority. JSON Schema under `protocol/schemas/` is a mirror and is weaker for opaque bodies and for a WWAP envelope payload. `wwaa_core` imports only the standard library and `rfc8785`, and does not import `wwaa_ledger`. `wwaa_ledger` may import `wwaa_core`. Names that must match on both sides are locked by `tests/protocol/contracts/test_ledger.py`.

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
- Merkle (leaf `0x00`, node `0x01`, root tag `wwaa-poc/v1/merkle.root`) is described in `dst.py` and is not executed. There is no Merkle module in this package.
- `rfc8785` 0.1.4 does not escape U+2028 or U+2029. This PoC follows that library and does not rewrite the bytes.
- Strings are not normalised and are not rejected for failing Unicode normalisation form C. They pass through untouched (RFC 8785 section 3.1). Review U-08's NFC rejection lost. The RFC 8785 section 3.2.3 sorting example, which contains U+FB33, is valid.
- A lenient parse (`reject_noncanonical=False`) accepts `-0` and yields the integer 0, so `dumps` writes `0`. A strict parse (`reject_noncanonical=True`) rejects `-0` as a non-canonical byte string.
- `signature.block` does not enforce the SLH-DSA signature lengths. Those lengths are `dst.SUITES` for the crypto package. The sealed box does enforce the FrodoKEM ciphertext length (9752) and the 12-byte AEAD nonce.

## Open questions

- The preimage of `execution_domain_digest` (mesh id, genesis checkpoint, asset registry) is not frozen. Callers supply the digest.
- `all_in_total` is outside `term_cid`. Which component computes it is open.
- A transaction balances per asset and exponent. Which account kind each operation may touch is the handler's job and is not frozen here.
- How a checkpoint epoch relates to an account policy epoch is not frozen.
- The domain tag `wwaa-poc/v1/sealed.kdf` is reserved. The KDF steps are not in this package.
- JSON Schema for an opaque body cannot repeat the float ban. Callers must use `loads_strict` before a schema tool.

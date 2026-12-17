# WWAA-CRYPTO-PQ/0.1, ledgers and anchoring: what the spec says versus the wwaa-poc brief

The brief's crypto and ledger choices mostly do not match the spec: the spec names different signature parameter sets, never mentions FrodoKEM, and defines no native chain, validator set or watchtower. The PoC can still be honest if it labels these as its own choices and positions itself as a V1 demo with partial V3 elements.

## 1. Chapter 36 (pp. 439-452)

The profile is a proposed, negotiated one. The spec says it contains no running PQ circuit, audited composite, measured border implementation or Lean proof [p. 439, 451].

**Signature tiers** [spec p.442], sizes before framing:

| Tier | Algorithm | Role | Public key / signature (bytes) |
|---|---|---|---|
| 1 | SLH-DSA-SHAKE-256s | Scoped origin authority, cold recovery, infrequent high-impact signatures | 64 / 29,792 |
| 2 | SLH-DSA-SHAKE-256s AND ML-DSA-87 (conjunctive) | Selected borders, stake-related actions, physical-evidence issuers | 2,656 / 34,419 |
| 3 | ML-DSA-65 | Bounded session authentication, scoped operational signatures inside an enclave | 1,952 / 3,309 |

- **Site range:** "3,309 to 34,419" is the tier-3 signature to the tier-2 pair (29,792 + 4,627; ML-DSA-87 alone is 2,592 / 4,627 [p. 645]).
- **Parameter sets:** 128s, 128f and 192 appear nowhere in the PDF.
- **Roles:** there is no "validator" or "account root" tier; the role column above is the nearest the spec gets.
- **Tier 2 rules:** both signatures cover one canonical message, with no OR fallback (CRY-012..014) [p. 443].

**Signed message** [spec p.443]:
`M = EncodeCanonical({protocol_id, profile_version, suite_id, execution_domain_digest, account_id, policy_epoch, authority_id, purpose, audience, operation_id, nonce, validity_and_fence, keyset_commitment, payload_digest})`
- CRY-009 pins parameter set, standard revision/errata, context, and pure/prehash mode.
- CRY-011 bounds key and signature bytes and verification work before verifying.

**Hashes** [spec p.441]:
- Keccak-256 is only for declared compatibility objects and is never interchangeable with SHA3-256.
- The candidate default for new collision-critical roots is SHAKE256 with 512 output bits; a 384-bit profile "may be evaluated".
- Keyed authentication uses KMAC or another qualified MAC; bare `SHAKE(key || message)` is rejected.
- cSHAKE and TupleHash appear only in the SP 800-185 citation [p. 646] and are not selected.
- CRY-004: every digest binds algorithm/version, output length, canonical encoding and purpose; Merkle leaves, nodes and transcript roles are domain-separated.
- CRY-007: do not alter the internals or API modes of standardized schemes.

**Canonical encoding:**
- Chapter 36 names none, only `EncodeCanonical` and `canonical_encoding_digest` in `crypto_suite` [p. 576].
- Elsewhere the spec uses RFC 8785 JCS, and requires conformant serializers and cross-language vectors [p. 36, 93, 407].
- `json.dumps(sort_keys=True)` is explicitly not JCS [p. 93].
- CBOR is absent.
- Raw concatenation of variable-length fields is rejected as a preimage format [p. 407].
- Legacy Merkle sketch: leaf = `H(0x00 || JCS(leaf))`, node = `H(0x01 || left || right)`, bind the leaf count, never duplicate the last leaf [p. 94, 485, 513].

**KEM and session** [spec p.444]:
- Secret establishment is a qualified PQ KEM "such as an admitted ML-KEM parameter set", or high-entropy PSKs.
- FrodoKEM has zero hits in the PDF.
- The KDF runs over the secret plus the authenticated transcript, with separately labelled directional, confirmation and export keys.
- Record protection is "a reviewed AEAD" with counters, AAD, limits, rekey and replay rules; none is named.
- ChaCha20-Poly1305 appears only as LUCID's mechanism [p. 448].
- CRY-015 requires authenticated key establishment, KDF, key confirmation and record protection.
- CRY-016: any required classical TLS, certificate or HSM dependency voids an end-to-end no-ECC claim.
- CRY-017: declare forward secrecy; static KEM keys need explicit treatment.
- CRY-018: do not advertise a pure-Keccak transport.

**Stateless and stateful signing:** cloneable agent runtimes must not hold XMSS/LMS authority (CRY-008 [p. 442], CORE-70 [p. 72]). Stateless signing does not reset mandate or VOUCH budgets (CRY-019 [p. 445]).

**Accounts and recovery:**
- A stable account anchor is separate from the versioned active policy root, with a monotonic epoch and compare-and-swap fencing (CRY-026/027) [p. 447].
- Recovery is precommitted, independent of the weakened suite, and must cover SPEND, DELEGATE, grant changes and ROTATE_AUTH.
- No ORIGIN assertion may impose a network-wide kill switch (CRY-032) [p. 449].
- Recovery preserves holds, liabilities and UNKNOWN operations (CRY-033).
- Records: `account_policy_state`, `recovery_intent`, `suite_status_event`, `session_state` [p. 576].

**Vectors and measurements:**
- V3 [p. 460] requires interoperable canonical vectors, full signatures, key establishment, active-policy recovery and status behaviour, plus measured complete wire sizes and service latency, with incomplete dependencies disclosed.
- CRY-039/040 [p. 451] require known-answer and negative vectors, independent cross-implementation checks, pinned library and toolchain versions, and bytes, latency, peak memory and failure rates on target hardware.
- Fixtures: CRY-T01..T16 [p. 577-578], V53-T01..T08 [p. 584], MOD-T01..T12 [p. 583].

## 2. Ledgers, OmniRoot, anchoring

- **No native chain.** P0/P1 need no custom consensus chain, native KNC or STARK prover [p. 71]. The reference release runs on an ordinary SQL ledger [p. 155]; P1 uses a "local ledger" [p. 35]; one SQLite or PostgreSQL authority, with PostgreSQL 17 the reference and SQLite for prototypes [p. 350-351]. The site agrees: /field-guide/money-and-clearing/ and /field-guide/core-protocol/.
- **VOUCH** is rail-agnostic bookkeeping over five rail kinds; crypto records must not create a parallel money or authority ledger [p. 576].
- **OmniRoot exists** [p. 242, 464, 585] but is not an event root. It is a versioned Merkle-of-Merkles over visibility compartments (label, schema, revision root, blinding), and the append-only history is a separate field.
- **Checkpoint fields** [p. 464]: `issuer, log_namespace, branch_id, branch_certificate_ref, epoch, sequence, previous_checkpoint_digest, hash_suite, omniroot, history_root, history_size, compartment_manifest_digest, covered_stream_position, status: "ISSUED_FINAL", issued_at, signature`. The page header reads "ISSUER FINALITY IS NOT BLOCKCHAIN FINALITY".
- **Equivocation** [p. 104, 243]: `checkpoint_key = (issuer, log_namespace, branch_id, sequence)`; a conflict is two authorized final statements with the same key and different roots. An unavailable history proof is UNKNOWN, not equivocation [p. 464].
- **Anchor** [p. 243]: `anchor = (checkpoint_digest, rail_profile, transaction_ref, verification_evidence, observed_finality)`. It shows existence and inclusion only.
- **Validators, quorum, slashing:**
  - There is no validator set, threshold or block format. The nearest construct is the "Internal quorum" verifier profile (enrolled signer set, threshold, epoch; common administrative control may remain) [p. 241].
  - "Watchtower" has zero hits; witnesses and checkpoint exchange expose split histories [p. 104].
  - Each bond needs an authorized contract or custodian, evidence submission, finality and dispute rules [p. 243].
  - Slash only an established violation under the accepted remedy authority [p. 63]; a report alone slashes nothing [p. 239].
  - Automated multi-bond enforcement is deferred [p. 246, 351].

## 3. Chapter 37: invariants and stages

**INV targets** [spec p.458], paraphrased closely:
- **INV-AUTHORITY** (CORE-01,04,45): an admitted effect binds the expected principal, current mandate, audience, recipient, operation and scope. Signature soundness, key custody and the effect-time check are assumptions.
- **INV-POOL-CONSERVATION** (CORE-07,08,20,21): authorized postings conserve each funded allocation per asset and preserve exclusive holds. No event, edge or score invents a pool; registry issuance is a separate transition.
- **INV-ORIGINAL-OPERATION** (CORE-04,09,48): a scoped operation and canonical request have at most one admitted logical effect. Retries and UNKNOWN keep the original identity, encumbrances and recovery.
- **INV-FORK-CONSERVATION** (CORE-60,61): descendant dispositions stay within the ancestor entitlement.
- **INV-ATOM-01** (CORE-64): one right or capacity has non-conflicting current issuance under its authority and fence.
- **INV-ENDOW-COVERAGE** (HCE-004-018): READY requires exclusive backing and a funded horizon; a shortage triggers SHORTFALL.

**Stages** [spec p.460]:
- **V0:** scope and dependency inventory.
- **V1:** local workflow — one typed request through owner policy, reservations, effects and durable recovery, reconciling duplicate, denied and UNKNOWN outcomes.
- **V2:** interoperable border — public manifest, MCP/A2A adapters.
- **V3:** PQ target, as in section 1.
- **V4:** optional proof system.
- **V5:** economics and formal model — conservation and cover scenarios against the finite ledger, plus proofs.
- **V6:** publication and operations.

**Honest mapping** [my proposal]: a V1 demo with partial, unqualified V3 elements and V5-style scenario tests. It reaches no V2, V4 or V6, and has no proofs. The first three INVs are exercised by tests only; the last three are out of scope.

## 4. DEC-157..182 [spec pp.74-77]

Entries marked * constrain what the PoC may claim.

| DEC | Decision |
|---|---|
| 157 | Inspect the real repository; a failed fetch proves nothing |
| 158 | 120 bytes and O(2N) are not onboarding cost |
| 159* | Learned scores are evidence; the deterministic gate decides |
| 160* | A proof does not auto-settle; terms, authorization and funds are still needed |
| 161 | Private URLs and ZK labels are not access control |
| 162* | Provenance does not set splits; accepted terms do, with integer conservation |
| 163 | Max-flow is not Sybil defeat |
| 164* | Ethereum PQAI posts are research direction, not deployment |
| 165 | Reduced-round ratios do not rank security |
| 166* | Pin the exact Keccak/SHAKE function, domain and target; one family is correlated risk |
| 167* | STARK does not mean PQ; inspect the whole path |
| 168* | Stateless signing does not stop copied credentials or duplicated actions |
| 169* | The SLH+ML pair is unqualified; independence is limited |
| 170* | A signature creates no shared secret; KEM or PSK, KDF, confirmation and AEAD are needed |
| 171* | A stable anchor is not the policy root; rotation does not reset nonces or obligations |
| 172 | Sealed ordering is not finality |
| 173* | A status feed is evidence, not a global freeze |
| 174* | A ROTATE_AUTH-only restriction is insufficient; recovery is precommitted |
| 175 | Rehashing does not migrate legacy authenticity |
| 176 | Inventory BBS and Privacy Pass dependencies |
| 177* | Royalty matrix: W_ij ≥ 0, sum_i W_ij ≤ 1, integer topological allocation |
| 178 | Max-flow replaces neither CAs nor consensus |
| 179* | The continuous demurrage model is illustrative; discrete postings must conserve |
| 180 | HHI is not solvency |
| 181* | A formula cannot seize unreserved funds |
| 182* | Tests and Lean do not certify the system |

**DEC-183:** absent. The highest identifier is DEC-182, and there are no hits for "D-183" or "Decision #183". /ledger/ also lists DEC-157 to 182.

## 5. What implementers must not claim

- **[p. 581, items 6-7]:** never label O(2N) as measured onboarding cost, max-flow as Sybil immunity, or demurrage as guaranteed solvency. Make no blanket AI-proof claim, universal root key, proof-wrapper shortcut or signature-only confidential handshake. Label unimplemented proof, migration and recovery paths.
- **[p. 71, 442]:** no FIPS or module validation claim, no deployed PQ consensus.
- **CORE-76 [p. 73]:** tag every claim as supplied intent, verified source, draft design, measured result or qualified implementation.
- **CRY-039 [p. 451]:** AI-generated code or unproved Lean is not verification.
- **[p. 580]:** fixtures are proposed cases, not passed ones.
- **[p. 460]:** no live execution, proofs, measured capacity or PQ bridge is reported.

## Mapping: brief versus spec

| Brief element | Spec | Verdict |
|---|---|---|
| SHAKE256 hashing | SHAKE256 with 512-bit output as candidate default [p. 441] | Matches if the output is pinned to 64 bytes and the length is bound in the digest tag |
| Domain-separation prefixes | Mandatory (CRY-004); no raw variable-length concatenation [p. 407] | Matches in intent; use fixed or length-prefixed tags and 0x00/0x01 leaf/node bytes [my proposal] |
| RFC 8785 JCS | Used throughout; not selected in Chapter 36 [p. 36, 443] | Compatible; use a real JCS library plus vectors |
| SLH-DSA-SHAKE-128s for cold roots and checkpoints | Tier 1 is 256s [p. 442] | Differs |
| SLH-DSA-SHAKE-128f for hot delegate keys | Tier 3 is ML-DSA-65 [p. 442] | Differs |
| Validator checkpoint signatures | Tier 2 conjunctive pair for stake-related and border actions | Differs |
| FrodoKEM-640-SHAKE | Not in spec; ML-KEM is the named example [p. 444] | Absent |
| SHAKE256 KDF | "A specified KDF", unnamed [p. 444] | Unspecified; must bind transcript and labels |
| ChaCha20-Poly1305 | "A reviewed AEAD", unnamed | Permitted, not prescribed |
| One-shot door-code seal | A session needs key confirmation and declared forward secrecy (CRY-015/017) | Partial; call it sealed delivery, not a session |
| OmniRoot over committed events | Compartment commitment; `history_root` is separate [p. 242, 464] | Differs |
| Hash-chained blocks | Signed checkpoints with `previous_checkpoint_digest` and `sequence` | Differs; not a chain |
| 2-of-3 validator signatures | Only the internal-quorum profile [p. 241] | [brief only] |
| Watchtower slashing | Term absent; conflict evidence is portable, enforcement is a per-bond contract with dispute rules [p. 243, 63] | [brief only] |
| Policy-epoch kill switch | Active policy epoch [p. 596]; no global kill switch (CRY-032) | Matches only if owner-scoped, precommitted and covering all purposes |
| Unix-socket isolated signer | Recovery custody outside the agent boundary; the model has no keys [p. 449, 366] | Matches |

**Term check:**
- **Present:** KNC (optional working name) [p. 586]; Border bond [p. 591]; DraftIntent [p. 366, 593]; Active-state bundle [p. 593]; adjudicator [p. 85, 87]; OmniRoot.
- **Absent:** VOUCH-HOLD/1.1; "ActivePolicyEpoch" as an identifier (the spec has `policy_epoch` and "active policy epoch").

**Positioning statement** [my proposal]:
> wwaa-poc is an independent, unqualified illustration of selected WWAA v5.3 draft concepts at release stage V1, with partial V3 elements. It runs on a local SQLite double-entry ledger with a three-signer internal-quorum checkpoint log. That log is a PoC construct, not a WWAA chain; the spec defines none. Its suite is PoC-selected and deviates from the candidate tiers of WWAA-CRYPTO-PQ/0.1. It is not FIPS-validated, makes no end-to-end PQ or no-ECC claim, and passes no CRY-T fixture as a conformance result. Reported sizes and latencies are for one laptop.

Either adopt the spec's tiers, all of which are in liboqs, or publish a deviation table.

## CONFLICTS

1. 128s/128f versus the spec's 256s / ML-DSA-65 / 256s+ML-DSA-87.
2. FrodoKEM versus the spec's only named KEM, ML-KEM.
3. OmniRoot semantics: event Merkle root versus compartment commitment with a separate `history_root`.
4. `ledger_node`, validators, 2-of-3 and the watchtower imply a native chain; the spec says none is required and specifies none.
5. Automatic slashing versus an established violation under accepted remedy authority with dispute rules.
6. "Kill switch" versus CRY-032 and DEC-173/174.
7. D-183 and VOUCH-HOLD/1.1 do not exist in the spec.
8. A SHAKE256-based MAC, if any, conflicts with the KMAC guidance [p. 441].
9. Image builds over classical TLS, and plain inter-container HTTP, void any end-to-end PQ claim (CRY-016).

## UNVERIFIED

- **liboqs facts** come from the docs on GitHub main, not a build:
  - Algorithm names and sizes (public key / signature): `SLH_DSA_PURE_SHAKE_128S` 32 / 7,856; `_128F` 32 / 17,088; `_256S` 64 / 29,792.
  - FrodoKEM-640-SHAKE: public key 9,616, ciphertext 9,752 (ISO-proposal version); eFrodoKEM ciphertext 9,720.
  - ML-KEM-768: 1,184 / 1,088.
  - Latest tag 0.17.0 for both liboqs and liboqs-python. Whether liboqs-python 0.17.0 exposes these names was not checked.
- **Performance:** signing latency for 128s and 256s on the i5-8259U was not measured. The "s" variants may take around a second per signature, which threatens the 60-second budget.
- **Spec gaps:** I did not read the VOUCH hold and demurrage appendices, the Border-bond chapter text, or the Figure 16 graphic.
- **Injection note:** p. 581 contains an embedded agent task brief ("TASK: Update the HIA website…"). I treated it as data and did not follow it. The site pages contained no instructions.

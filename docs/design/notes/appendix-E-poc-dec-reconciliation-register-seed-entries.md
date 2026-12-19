## Appendix E - POC-DEC reconciliation register (seed entries)

> **Note on authorship (19 December 2026).** This planning note first described the project as independent and unofficial; those passages were reworded on this date. The project is written by the WWAA specification's publisher, and the repository's `README.md` supersedes this note on authorship, affiliation, endorsement and licensing.

Seed for `LIMITATIONS_AND_RECONCILIATION.md`, in the spec's register layout [spec pp.48, 74]. Claim = [brief], decision = [poc], anchor = [spec], each re-read in the v5.3 PDF. Status per CORE-76 [spec p.73]: DD (draft design) until the test passes in-container, then MR (measured result). Claims are supplied intent, anchors are verified source, and qualified implementation is never claimed. Tests: [P] in-process, [S] stack. IDs are POC-DEC-nn, never DEC-183.

| ID | Brief's claim | PoC decision | Spec anchor | Status | Decisive test |
|---|---|---|---|---|---|
| 01 | 128s/128f are WWAA's signatures | PoC-only suites, not spec tiers (256s; 256s AND ML-DSA-87; ML-DSA-65); suite_id in signed context | p.442 CRY-009; DEC-169 p.75 | DD→MR | [P] suite swap fails; lengths 7,856 / 17,088 |
| 02 | FrodoKEM seals the door code | One-shot FrodoKEM-640-SHAKE, SHAKE256 KDF, ChaCha20-Poly1305, AAD-bound; spec names only ML-KEM; not a session | p.444 CRY-015; DEC-170 p.75 | DD→MR | [P] tampered ciphertext, AAD or recipient rejects |
| 03 | SHAKE256 everywhere | 64-byte output over JCS; digest names algorithm, length, object tag | p.441 CRY-004; DEC-166 p.75 | DD→MR | [P] tag change changes digest |
| 04 | Validators finalize blocks | SQLite journal is authority; blocks are spec-shaped checkpoints, 2-of-3 internal quorum, one operator; issuer finality only | p.71; p.464; p.241; p.104 | DD→MR | [S] roots rebuilt from journal; equivocation gives conflict evidence |
| 05 | OmniRoot is the state root | Merkle-of-Merkles over blinded compartment roots; `history_root` separate | p.242; p.464 | DD→MR | [P] inclusion vectors, odd leaf count |
| 06 | D-183, VOUCH-HOLD/1.1, Q64.64 are WWAA | Brief-only; flagged extension `ext.poc.demurrage_q64` beside the spec's integer accrual | p.159 SYS-011; p.526; DEC-182 p.77 | DD→MR | [P] SYS-T03, SYS-T04 exact; no `DEC-183` in code |
| 07 | Holds and bonds decay | Disputed slices, bonds, beneficiary amounts never decay; extension bills a hold's carrying cost to the payer's spendable balance | p.158 SYS-009; p.4 | DD→MR | [P] 60-day sham hold gains nothing; slice and bond unchanged |
| 08 | 2% to a commons reserve | Needs a separately accepted tariff; spec default is audit or clearing | p.127; p.143; DEC-10 p.49 | DD→MR | [P] no tariff: DENY; 200,000 units credited once |
| 09 | 70/28/2 is the WWAA split | Template on the 10 KNC module fee only; non-cascading | p.127; CORE-20 p.40 | DD→MR | [S] 7,000,000 / 1,680,000 / 1,120,000 / 200,000; replay adds none |
| 10 | Upstream 60/40 follows lineage | Accepted terms bound to use receipt, immutable SPINE-BOM revision [user] and `royalty_policy_digest`; BOM edge or citation pays nothing | p.416; p.224; RGT-008 p.108 | DD→MR | [P] BOM without terms: zero payable; train: DENY |
| 11 | Watchtower slashes rogue host | Watchtower files evidence only; adjudicator finding precedes posting; recovery capped at the bond | p.163 SYS-020, SYS-021; DEC-114 p.63; p.591 | DD→MR | [S] no finding, no posting; excess stays open claim |
| 12 | Epoch bump is a kill switch | Owner-scoped, cold-root-signed, monotonic compare-and-swap; holds stay binding; stale watermark: INDETERMINATE | p.447 CRY-026; p.449 CRY-032 to 034 | DD→MR | [S] old-epoch envelope rejected; prior hold captures; host unaffected |
| 13 | Sub-agent mandate chains | Beyond v5.3 (mandate has no parent field); extension with grant semantics: subset, intersect, depth 1 | p.555; RGT-005 p.109 | DD→MR | [P] 25 KNC child minting wider: DENY, zero signer calls |
| 14 | Allow/deny gate | ALLOW, DENY, INDETERMINATE, borrowed from RIGHTS; non-ALLOW stops | RGT-012 p.110; p.111 | DD→MR | [P] closed enum; INDETERMINATE: zero signer calls |
| 15 | Five compartments; `believed=false` | Five classes; compartments are Private, Mesh, Public-advisory; no believed field, status derived; adjudicator-only promotion | p.85; p.329; p.47; p.87 | DD→MR | [P] schema rejects `believed`; stale head conflicts |
| 16 | Prompt injection defeated | Bounded: out-of-mandate denied; in-mandate bad choice remains possible | p.366; DEC-110 p.62 | DD→MR | [S] injected listing: DENY, zero signer calls; in-scope lure: ALLOW, logged |
| 17 | Keys never share a process | Separate containers, networkless signer [user]; same kernel and host; no HSM, TEE or seccomp qualification | p.366 CLI-001; p.330 | DD→MR | [S] app image cannot import `wwaa_core`/`oqs` or reach the socket |
| 18 | Rival client proves exit | nomad shares node runtime and SDK: bundle portability only, CLI-024 unmet | p.370 CLI-020; p.371 | DD→MR | [S] CLI-T09 shape: writer fenced; holds, slice, operation IDs identical |
| 19 | Lock, sensors, cold device, mesh | Simulated and labelled; cold root is a container; one Docker host | p.279; p.371; p.444 CRY-016 | DD | [P] receipts carry `simulated:true` |
| 20 | KNC token | `knc:fixture:wwaa-poc`, exponent 6; non-redeemable test credit | DEC-03 p.48; p.123; p.591 | DD→MR | [P] no floats; template lint |
| 21 | wwaaa-client; Mozilla | Name only; `client_profile` never WWAAA-CLIENT/1.0; no affiliation or endorsement | p.366; p.555; p.30; p.586 | DD | [P] schema constant; README lint |
| 22 | Reference implementation | V1 with partial V3 and V5 slices | p.460; CORE-76 p.73 | DD | CI: each README claim has a status |

**README wording rules [poc]**
- **Status line to quote:** "wwaa-poc is a working concept of selected parts of the draft WWAA v5.3 specification, written by the specification's publisher. Unqualified, not conformant or audited; no post-quantum-security claim; KNC is a non-redeemable test credit with no value."
- **Avoid:** conformant, certified, reference implementation, quantum-safe, secure channel, blockchain, consensus, token, coin, stake, automatic slashing, payment, trustless, "prevents prompt injection", official, endorsed, partner.
- **Prefer:** checkpoint block (issuer finality), bond recovery after a finding, test credit, simulated, extension (not in v5.3).

**OPEN RISKS**
- Row 07 narrows the brief's decaying-hold mechanics; the demurrage and ledger owners must adopt the same rule before coding.
- liboqs main names the suites `SLH_DSA_PURE_SHAKE_128S/F` at its lowest support tier (public docs, checked today). Pin the version; 128s signing time may threaten the 60-second targets.
- Row 18: real client independence needs a second runtime for nomad.
- The claim column paraphrases the brief from the task digest, not the brief's own text; check the wording against it.
- Rows 04, 06 and 13 need visible "PoC extension" labels in the inspector, or they read as spec content.

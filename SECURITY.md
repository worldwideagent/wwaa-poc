# Security and threat model

This is a local demonstration that must not be used to protect anything of value. Demo keys and KNC fixture balances have no external value. The project is not production-ready, has not been audited, and makes no quantum-safe claim.

## Scope today

The current branch contains cryptographic primitives, independent verification primitives, integer money arithmetic, core contracts, static boundary checks, and three standalone applications plus a demo control page. Its meaningful protocol attacker cases are malformed keys and signatures, modified messages or ciphertext, wrong binding context, unsupported suites, non-canonical verification inputs, and arithmetic conservation or rounding errors. Package tests exercise these cases locally without network access.

The tree also contains in-progress agent node, isolated signer, ledger, cold-device, owner-console and inspector services, the generated SDK and the compose files. They pass their package tests but have not been verified together as a running stack, are not covered by the evidence below, and must not hold anything of value. The applications and demo control page have been tested on built-in sample data and against a recorded stub node, not yet against a running node. Their fixture outcomes are not protocol attack results, and threats to node-connected components remain design inputs for later milestones.

## Assets and planned trust boundaries

The design identifies cold-root keys, validator keys, hot delegate and adjudicator keys, KEM secrets, mandate budgets, journal integrity, governed memory, sealed access codes, and private operation details as assets. The following boundaries are planned for M1 to M4:

- Browser to app or owner console: loopback HTTP, session cookie, Origin and Host checks, and CSRF token.
- App to its own node: an app-scoped bearer capability on a private two-member network.
- Node to signer: exact canonical bytes over a Unix socket with peer-user checks and stateless signer rechecks.
- Node to peers: signed envelopes on an internal plaintext mesh.
- Sequencer to validators: proposed checkpoint bytes, with validators re-executing journal transactions before signing.
- Owner console to node or ledger: cold-root-signed actions built from validated approval bytes.
- Build inputs: pinned image digests, package hashes, liboqs commit, and vendored-file checksums.

## Attacker model

### In scope for the planned stack

- Hostile application text that steers a proposer toward an out-of-mandate draft.
- A compromised application or model that can draft and read within its capability but has no key material.
- A compromised node attempting to use its signer outside the mandate.
- A stolen hot key before and after an owner-scoped epoch change.
- A malicious counterparty that lies, replays, substitutes terms, withholds messages, or signs contradictory bodies.
- One malicious validator or a malicious keyless sequencer.
- Replay, audience confusion, suite substitution, CSRF, DNS rebinding, and modified export bundles.
- Malformed or oversized primitive inputs at the current API boundary.

### Out of scope or unmitigated

- Two colluding validators, the single operator, a compromised Docker daemon, kernel, or host user.
- Hardware key protection, trusted execution, side-channel resistance, and qualification of the container isolation boundary.
- Independent organisations, WAN operation, public-network consensus, sequencer failover, and censorship resistance.
- Real payments, real locks or sensors, person-bound physical access, and protection of valuable secrets.
- Harmful choices that remain inside an over-broad mandate (DEC-110, v5.3 p.62).
- Physical-world truth, cross-organisation atomicity, universal Sybil resistance, and recovery beyond finite pledged cover.
- End-to-end post-quantum transport: build-time classical TLS and planned plaintext HTTP remain (p.444).
- Forward secrecy for captured plaintext container traffic and confidentiality from other mesh members.
- A second independent protocol runtime. The verify-only package currently covers primitives only, leaving CLI-020 and CLI-024 unmet (pp.370-371).

## Claims with current test evidence

Each row is limited to the named code and tests. `make wp WP=P1`, `make wp WP=Y1`, and `make wp WP=MONEY` run the respective suites in local containers.

| Claim | Evidence on this branch | Scope limit |
|---|---|---|
| Unsupported suites and incorrect key or input lengths are rejected | `protocol/wwaa_core/crypto_pq/`; `tests/protocol/crypto/test_signatures.py` and `tests/protocol/crypto/test_sealed.py` | Primitive APIs only |
| Modified signature inputs and sealed-box ciphertext or binding context fail verification | `tests/protocol/crypto/test_signatures.py`; `tests/protocol/crypto/test_sealed.py` | Does not review the enclosing protocol or sealed-box composition |
| The pinned liboqs self-test checks mechanism names, version, and exact sizes | `deploy/base/selftest_oqs.py`; `protocol/wwaa_core/crypto_pq/selftest.py`; `tests/protocol/crypto/test_selftest_and_hygiene.py`; `make smoke` | Availability and shape checks, not algorithm validation |
| An independent standard-library verifier accepts selected NIST FIPS 205 known answers | `protocol/wwaa_verify2/slhdsa.py`; `tests/verify2/test_slhdsa.py`; `protocol/schemas/vectors/` | Verify-side subset only; no module validation or independent runtime claim |
| Independent JCS, digest, Merkle, and canonical report checks reject invalid forms and modifications | `tests/verify2/test_jcs.py`; `tests/verify2/test_digest.py`; `tests/verify2/test_merkle.py`; `tests/verify2/test_report.py` | Primitives, not a complete block or bundle verifier |
| The app base image contains no protocol crypto modules or liboqs files | `make smoke`; `deploy/base/Dockerfile` | Base image only; no application service image exists |
| Integer index, hold, bond, dispute, and allocation operations preserve their tested arithmetic invariants | `tests/protocol/money/`; `tests/fixtures/contract/golden_numbers.json`; `make golden-check` | Pure functions, not a durable or authorised ledger |
| Document paths, cited decisions, command targets, affiliation wording, and generated register content are checked | `tools/docs_check.py`; `tests/docs/`; `make docs-check` | Textual consistency checks, not proof of the underlying claims |

No current test establishes protection against a compromised service, malicious browser content, network attacker, or colluding validator.

## Planned claims and their gates

| Milestone | Planned check |
|---|---|
| M0 | Static import and distribution canaries reject planted plane violations; topology checks reject unintended network and volume holders |
| M1 | App images lack protocol and key material; app networks reach only the intended node listener |
| M1 | DENY and INDETERMINATE drafts produce no signer socket accept; an over-limit direct socket request fails |
| M1 | Hostile text remains inert on trusted pages; foreign Origin, Host, or missing CSRF token is rejected |
| M1 | One validator signature is insufficient; tampered journal or checkpoint data prevents finality |
| M3 | Modified, incomplete, stale, or live-writer bundles fail import; both verification reports must match |
| M4 | The six scripted attacks fail at their named boundary, with zero signer calls where required |
| M5 | Whole-stack and mobile audits record their measured scope and unresolved failures |

These rows describe acceptance work, not capabilities available today.

## Reporting a problem

Report a defect or a discrepancy between a claim and its evidence through the repository's issue tracker. Include the document or source path, the command run, its output, and the smallest reproduction. Do not attach private keys, personal data, or valuable material; this repository is a demonstration and has no confidential disclosure process.

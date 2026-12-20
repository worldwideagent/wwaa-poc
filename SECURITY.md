# Security and threat model

This is a local demonstration that must not be used to protect anything of value. Demo keys and KNC fixture balances have no external value. The project is not production-ready, has not undergone an independent security review, and makes no quantum-safe claim.

## What the Act 1 audit can establish

`make audit` checks consistency of a completed run. It trusts the local Docker host and public genesis. A host administrator controls both the evidence and the software checking it. Passing this check offers no protection from a compromised host or colluding participants.

The host reads selected records inside the named project's services. It streams them to a verifier with no network and a read-only filesystem. The verifier receives no private keys, application credentials or opened door codes. Reports should contain counts and failure categories only. Managed runs use the same local hooks-token mechanism as `make web`.

## Scope today

The current branch contains cryptographic primitives, independent verification primitives, integer money arithmetic, core contracts, static boundary checks, the generated SDK (`sdk/wwaa_app_sdk/`), four node-connected applications (`apps/`), a demo control page (`scenarios/control/`), and the compose protocol and ledger services (`protocol/wwaa_services/`, `protocol/wwaa_ledger/`, `docker-compose.yml`). Meaningful protocol attacker cases tested in package suites include malformed keys and signatures, modified messages or ciphertext, wrong binding context, unsupported suites, non-canonical verification inputs, arithmetic conservation or rounding errors, and gate/node/ledger boundary refusals.

The compose stack runs on this branch, and real-node tests (such as `tests/protocol/node/test_r11_act1_app_shapes.py`) exercise exact guest and host app mandate and draft shapes against the node and signing ledger. Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open while the full hooks network check awaits later services. Later-milestone containers (`watchtower`, `nomad-verify2`, `redteam-actor`) remain stubbed, the stack has not undergone an independent security review, and it must not hold anything of value. Under `make web`, the demo control page runs `HttpControlPort` (`scenarios/control/__main__.py`) with a live per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) that can advance ledger time and drop acknowledgements on nodes; under plain `make up`, hooks are off and the token is empty so the control page fails closed. Each application and the control page also retain standalone sample-data modes for local unit tests, whose fixture outcomes are not protocol attack results.

## Assets and trust boundaries

The design identifies cold-root keys, validator keys, hot delegate and adjudicator keys, KEM secrets, mandate budgets, journal integrity, governed memory, sealed access codes, private operation details, and (under `make web`) the demo-hooks bearer token as assets. The following boundaries apply across the compose stack (the M1 gate and M2–M4 gates remain open):

- Browser to app, demo control, or owner console: loopback HTTP via `edge-proxy`, session cookie, Origin and Host checks, and CSRF token.
- App to its own node: an app-scoped bearer capability on a private two-member network.
- Demo control page to hooked nodes and ledger sequencer (`make web` only): an ephemeral per-run bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) over the internal `hooks` network, capable of advancing ledger time and dropping acknowledgements; disabled under plain `make up`.
- Node to signer: exact canonical bytes over a Unix socket with peer-user checks and stateless signer rechecks.
- Node to peers: signed envelopes on an internal plaintext mesh.
- Sequencer to validators: proposed checkpoint bytes, with validators re-executing journal transactions before signing.
- Owner console to node or ledger: cold-root-signed actions built from validated approval bytes.
- Build inputs: pinned image digests, package hashes, liboqs commit, and vendored-file checksums.

## Attacker model

### In scope for the stack

- Hostile application text that steers a proposer toward an out-of-mandate draft.
- A compromised application or model that can draft and read within its capability but has no key material.
- A compromised node attempting to use its signer outside the mandate.
- A stolen hot key before and after an owner-scoped epoch change.
- A malicious counterparty that lies, replays, substitutes terms, withholds messages, or signs contradictory bodies.
- One malicious validator or a malicious keyless sequencer.
- Replay, audience confusion, suite substitution, CSRF, DNS rebinding, and modified export bundles.
- Malformed or oversized primitive inputs at the current API boundary.
- Unauthorised calls to demo hook routes when hooks are disabled (`make up`) or without the per-run hooks bearer token (`make web`).

### Out of scope or unmitigated

- Two colluding validators, the single operator, a compromised Docker daemon, kernel, or host user.
- Under `make web`, exposure of the per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`) via container environment variables (visible to `docker inspect` on the host) or compromise of the demo control container; any holder of that live bearer token can advance ledger time and drop acknowledgements on every hooked node (ruling 22). Plain `make up` avoids this exposure by keeping hooks off and the token empty.
- Hardware key protection, trusted execution, side-channel resistance, and qualification of the container isolation boundary.
- Independent organisations, WAN operation, public-network consensus, sequencer failover, and censorship resistance.
- Real payments, real locks or sensors, person-bound physical access, and protection of valuable secrets.
- Harmful choices that remain inside an over-broad mandate (DEC-110, v5.3 p.62).
- Physical-world truth, cross-organisation atomicity, universal Sybil resistance, and recovery beyond finite pledged cover.
- End-to-end post-quantum transport: build-time classical TLS and plaintext inter-container HTTP remain (p.444).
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
| The app base image and built per-app service images contain no protocol crypto modules or liboqs files | `make smoke`; `make images`; `make images-check`; `deploy/base/Dockerfile`; `deploy/images/Dockerfile.app`; `deploy/images/contents.lock.json`; `tools/image_check.py` | Offline image-content and lock checks. Runtime stack boundary probes (`make boundaries-stack`) remain pending, and the M1 gate remains open |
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

Report a suspected vulnerability privately with the "Report a vulnerability" button on the repository's Security tab (GitHub private vulnerability reporting), not in a public issue. Only the maintainers see the report until it is resolved.

Report any other defect, or a discrepancy between a claim and its evidence, through the repository's issue tracker. Include the document or source path, the command run, its output, and the smallest reproduction. Do not attach private keys, personal data, or valuable material: this repository is a demonstration that holds nothing of value.

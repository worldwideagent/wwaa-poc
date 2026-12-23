# Security and threat model

This is a local demonstration that must not be used to protect anything of value. Demo keys and KNC fixture balances have no external value. The project is not production-ready, has not undergone an independent security review, and makes no quantum-safe claim.

## Standalone checkout

Run the [standalone checkout](docs/design/CHECKOUT-5.6.md) on a single-user machine.
Keep both listeners on loopback. Anyone able to operate the host UI can act on
the test account. The UI service holds the local bearer grant. Treat the grant,
journal, writer witness and exported operation history as private demo data.
Keep them out of shared directories, logs and issue reports.

One owner service stores its disposable Ed25519 private key in the checkout
database. It signs all three roles. The adjacent writer witness can detect a
stale primary database if the witness remains current. Restoring both files,
running clones or compromising the host defeats that protection. A receipt
alone cannot prove that every writer or external payment processor would
respect a refusal. The [scope comparison](docs/design/MIGRATION-5.6.md)
details the missing owner, recovery and funding evidence.

## What the Act 1 audit can establish

`make audit` checks consistency of a completed run. It trusts the local Docker host and public genesis. A host administrator controls both the evidence and the software checking it. Passing this check offers no protection from a compromised host or colluding participants.

The host reads selected records inside the named project's services. It streams them to a verifier with no network and a read-only filesystem. The verifier receives no private keys, application credentials or opened door codes. Reports should contain counts and failure categories only. Managed runs use the same local hooks-token mechanism as `make web`.

The final check in `make story RUN_ID=story` extends ledger replay to three bookings. It checks payment details, budget anchors, the transfer bundle and import reports. The original app, node and signer must have exited. A non-root container with no network mounts only the original node's data volume read-only and stages a temporary SQLite copy in memory. The replay covers signed ledger operations. It excludes later peer conversations, local signer logs, the isolated drill journals and the standalone checkout.

## Scope today

The current branch contains cryptographic primitives, independent verification primitives, integer money arithmetic, core contracts, static boundary checks, the generated SDK (`sdk/wwaa_app_sdk/`), four node-connected applications (`apps/`), a demo control page (`scenarios/control/`), and the compose protocol and ledger services (`protocol/wwaa_services/`, `protocol/wwaa_ledger/`, `docker-compose.yml`). Meaningful protocol attacker cases tested in package suites include malformed keys and signatures, modified messages or ciphertext, wrong binding context, unsupported suites, non-canonical verification inputs, arithmetic conservation or rounding errors, and gate/node/ledger boundary refusals.

Real-node tests such as `tests/protocol/node/test_r11_act1_app_shapes.py` exercise the guest and host mandate and draft shapes against the node and signing ledger. Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. The isolated `make demo` run ends with `make audit`. The live SDK checks and boundary probes run under `make test-stack`. The M1 gate remains open pending review of the complete boundary results.

Under `make web` and managed web runs, the demo control page uses `HttpControlPort` (`scenarios/control/__main__.py`) with a live per-run hooks bearer token (`WWAA_HOOKS_TOKEN` / `WWAA_CONTROL_TOKEN`). It can advance ledger time and drop acknowledgements on nodes. Plain `make up` leaves hooks off and the token empty. The applications and control page also have sample-data modes for local unit tests. Their fixture outcomes cannot establish how deployed services respond to attacks.

**Keep exported bundles private.** A Nomad transfer includes account identifiers, terms, signed operations, active-state data and journal history in base64-encoded JSON. Anyone with the file can read that information. Use only the seeded accounts, keep downloads local, delete them after the transfer and exclude them from public issue reports. A successful signature check says nothing about who else has a copy.

## Assets and trust boundaries

The design identifies cold-root keys, validator keys, hot delegate and adjudicator keys, KEM secrets, mandate budgets, journal integrity, governed memory, sealed access codes, private operation details, and (under `make web`) the demo-hooks bearer token as assets. The following boundaries apply across the compose stack (the M1 gate and M2–M4 gates remain open):

- Browser to app, demo control, or owner console: loopback HTTP via `edge-proxy`, session cookie, Origin and Host checks, and CSRF token.
- App to its own node: an app-scoped bearer capability on a private two-member network.
- The demo control page uses an ephemeral bearer token for requests to the nodes and sequencer on the internal `hooks` network. The predefined drills use the `harness` network. Anyone with the token and access to the relevant listener can exercise those controls.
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
- A stolen hot key before and after an owner-scoped epoch change. The ledger and the stale-key drill enforce the change, but an owner cannot yet start or complete one from the console (see "Epoch kill switch" in [LIMITATIONS_AND_RECONCILIATION.md](LIMITATIONS_AND_RECONCILIATION.md)).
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
- In the optional phone configuration, any client able to reach the three plaintext app ports can read and submit demo forms. Origin and CSRF checks do not authenticate the person using a phone. Keep this configuration off shared networks.
- In the optional model configuration, a separate process receives the guest's goal and untrusted listing or quote information. It may retain the text or propose a harmful in-scope action. A compromised gateway has an outbound network interface. The fixed relay destination constrains the provided program, without imposing a network firewall on that process.
- Harmful choices that remain inside an over-broad mandate (DEC-110, p.66).
- Physical-world truth, cross-organisation atomicity, universal Sybil resistance, and recovery beyond finite pledged cover.
- End-to-end post-quantum transport. Build-time classical TLS and plaintext inter-container HTTP remain (CRY-016, p.459).
- Forward secrecy for captured plaintext container traffic and confidentiality from other mesh members.
- An independent second runtime. Nomad and the original client share the protocol service code and SDK. Their two transfer checks use different implementations, but both rely on the same host and trust data. CLI-020 and CLI-024 remain unmet (pp.385–386).

## Claims with current test evidence

Each row is limited to the named code and tests. `make wp WP=P1`, `make wp WP=Y1`, and `make wp WP=MONEY` run the respective suites in local containers.

| Claim | Evidence on this branch | Scope limit |
|---|---|---|
| Unsupported suites and incorrect key or input lengths are rejected | `protocol/wwaa_core/crypto_pq/`; `tests/protocol/crypto/test_signatures.py` and `tests/protocol/crypto/test_sealed.py` | Primitive APIs only |
| Modified signature inputs and sealed-box ciphertext or binding context fail verification | `tests/protocol/crypto/test_signatures.py`; `tests/protocol/crypto/test_sealed.py` | Does not review the enclosing protocol or sealed-box composition |
| The pinned liboqs self-test checks mechanism names, version, and exact sizes | `deploy/base/selftest_oqs.py`; `protocol/wwaa_core/crypto_pq/selftest.py`; `tests/protocol/crypto/test_selftest_and_hygiene.py`; `make smoke` | Availability and shape checks, not algorithm validation |
| An independent standard-library verifier accepts selected NIST FIPS 205 known answers | `protocol/wwaa_verify2/slhdsa.py`; `tests/verify2/test_slhdsa.py`; `protocol/schemas/vectors/` | Verify-side subset only; no module validation or independent runtime claim |
| Independent JCS, digest, Merkle, and canonical report checks reject invalid forms and modifications | `tests/verify2/test_jcs.py`; `tests/verify2/test_digest.py`; `tests/verify2/test_merkle.py`; `tests/verify2/test_report.py` | Primitive-level checks only |
| The app base image and built per-app service images contain no protocol crypto modules or liboqs files | `make smoke`; `make images`; `make images-check`; `deploy/base/Dockerfile`; `deploy/images/Dockerfile.app`; `deploy/images/contents.lock.json`; `tools/image_check.py` | Offline image-content and lock checks. The M1 gate remains open pending review of the full runtime probe results |
| Integer index, hold, bond, dispute, and allocation operations preserve their tested arithmetic invariants | `tests/protocol/money/`; `tests/fixtures/contract/golden_numbers.json`; `make golden-check` | Pure functions, not a durable or authorised ledger |
| Booking grants name one counterparty. The host requests separate zero-spend authority to consult the verifier. | `tests/apps/wwaaa_client/test_fresh_act1.py`, `tests/apps/openstay_host/test_module_workflow.py`, `tests/protocol/story_audit/verify.py` | Covers the demo apps and signed story grants. Other clients can request broader permissions. |
| The authoring node rejects unknown, foreign-only and wrong-role document references before pinning. | `tests/protocol/node/test_r11_terms_authoring.py`, `tests/protocol/node/test_m2_promotion.py` | Covers registered content and the seeded procedure. The node cannot attest to the real-world meaning of arbitrary app documents. |
| A procedure needs validation and cold approval before promotion | `tests/protocol/node/test_m2_promotion.py` | One preconfigured publication. No execution of arbitrary code |
| Only the three designated apps receive LAN ports. Only the guest gets model settings | `tests/boundary/topology/test_profiles.py` | Tests inspect the generated routes and configuration. No real network exposure test |
| A missing model, malformed response or timeout cannot silently switch the guest to a scripted proposal | `tests/apps/wwaaa_client/test_live_adapter.py` | Mocked model responses and an in-process app only |
| A signed use receipt and accepted policy bind the fee to a transaction | `tests/protocol/ledger_service/test_act2_royalty.py` | One licence chain, two upstream payees and a fixed tariff |
| A writer change retires the prior delegate while the frozen hold remains binding | `tests/protocol/ledger_service/test_act3_rebind.py` | One owner and a single move to a preconfigured runtime |
| The second verifier rejects malformed frames, reordered checkpoints, duplicate votes and an unauthenticated disputed line | `tests/verify2/test_import.py` and `tests/verify2/test_checkpoints.py` | Selected input and history checks. A full transfer also needs agreement with the primary report and current ledger state |
| Hostile text, mandate widening, a retired key and restricted use trigger the expected gate or ledger responses | `tests/protocol/drills/test_checks.py` | Scripted proposals and ephemeral keys. Signature counters are local to the drill process |
| Two conflicting signed observations support a capped forfeiture. A sham refund pair loses the same amount as its idle control | `tests/protocol/drills/test_decisions.py` | In-memory journals, local 128f checkpoint signatures and fixed amounts. No changes to the booking ledger |
| Document paths, cited decisions, command targets, affiliation wording, and generated register content are checked | `tools/docs_check.py`; `tests/docs/`; `make docs-check` | Textual consistency checks, not proof of the underlying claims |

No current test establishes protection against a compromised service, malicious browser content, network attacker, or colluding validator.

## Acceptance criteria beyond individual package tests

| Milestone | What to verify across the system |
|---|---|
| M0 | Static import and distribution canaries reject planted plane violations; topology checks reject unintended network and volume holders |
| M1 | App images lack protocol and key material; app networks reach only the intended node listener |
| M1 | DENY and INDETERMINATE drafts produce no signer socket accept; an over-limit direct socket request fails |
| M1 | Hostile text remains inert on trusted pages; foreign Origin, Host, or missing CSRF token is rejected |
| M1 | One validator signature is insufficient; tampered journal or checkpoint data prevents finality |
| M3 | Modified, incomplete, stale, or live-writer bundles fail import; both verification reports must match |
| M4 | All six drills report the expected outcomes, including zero signatures for denied proposals, a capped forfeiture and an allowed sham refund with no advantage over idle funds |
| M5 | Whole-stack and mobile audits record their measured scope and unresolved failures |

These rows describe what acceptance requires. Package tests alone cannot establish the integrated result. In particular, the drills use fresh fixtures and do not send hostile drafts to the three-booking ledger.

## Reopening a local SPINE file

Each new governed memory store records its single tenant under the same
SQLite writer lock used for decisions. Opening that file for another tenant
fails before a read. The service still authenticates its caller. This check
cannot defend against a party with write access to the whole database.

Before upgrading a populated, previously unbound file, stop its old writers
and preserve a consistent SQLite backup together with its logs. Obtain the
account ID and the corresponding memory-chain digest and position from a
trusted checkpoint retained independently of the restored file. From the
trusted node environment, use the reviewed values once.

```python
from wwaa_core.spine import ChainHead, Store

anchor = ChainHead(digest=checkpoint_digest, position=checkpoint_position)
with Store(path, tenant=account, legacy_binding=(account, anchor)) as memory:
    print(memory.memory_chain_head())
```

The store checks the supplied nonempty checkpoint inside the writer transaction,
including on a retry against an already bound file. A missing file or an older
snapshot fails before ownership can be accepted. A failed import can leave
an empty database, with no adopted tenant or partially replayed history.
Normal opens use only the account ID. The adoption check preserves the
original events and rejects a mismatched chain or signed decision account.
Without trustworthy ownership evidence, keep the file offline and recover
the original binding. Do not derive the checkpoint from the file being
adopted, start a second writer or roll back to a reader that ignores this
binding. This operation applies only to the PoC SPINE file. It does not
migrate an SDK journal, wallet or outstanding financial liability.

## Reporting a problem

Report a suspected vulnerability privately with the "Report a vulnerability" button on the repository's Security tab (GitHub private vulnerability reporting), not in a public issue. Only the maintainers see the report until it is resolved.

Report any other defect, or a discrepancy between a claim and its evidence, through the repository's issue tracker. Include the document or source path, the command run, its output, and the smallest reproduction. Do not attach private keys, personal data, or valuable material: this repository is a demonstration that holds nothing of value.

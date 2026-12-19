## Appendix M - Threat model and honest security claims

> **Note on authorship (19 December 2026).** This planning note first described the project as independent and unofficial; those passages were reworded on this date. The project is written by the WWAA specification's publisher, and the repository's `README.md` supersedes this note on authorship, affiliation, endorsement and licensing.

Basis for SECURITY.md. Evidence status (CORE-76) [spec p.73]: draft design plus results measured on one machine; a working concept by the specification's publisher, unqualified.

### M.1 Assets

| Asset | Held in | Loss means |
|---|---|---|
| Cold-root keys, SLH-DSA-SHAKE-128s [brief] | owner-console simulated device only | account takeover: mandates, epoch, rebinding |
| Validator block keys, 128s | one per validator | any two: ledger rewrite |
| Hot delegate and adjudicator keys, 128f | `<p>-signer`, on a signer-only key volume, never the socket volume [poc] | spend inside the mandate until epoch bump; forged promotions |
| FrodoKEM secret key | signer, decapsulate-only op [poc] | door codes readable |
| Mandate budgets (600 and 25 KNC) [brief] | mandate plus ledger reservations | overspend |
| Journal integrity | SQLite journal, checkpoint chain | false balances, holds, payouts |
| Memory integrity [user] | SPINE store, Procedures head, immutable SPINE-BOM revision and royalty_policy_digest [spec pp.224, 416] | poisoned Procedures, false royalty basis |
| Door code, private stay details | sealed payload, node, guest screen | physical access, privacy [spec p.279] |

### M.2 Trust boundaries

| Boundary | What crosses | Authentication |
|---|---|---|
| Browser to app, owner console, inspector (127.0.0.1) | forms, htmx POSTs, rendered untrusted text | start-up session token, SameSite=Strict cookie, Origin and Host allow-list, CSRF token [spec p.330]; plain HTTP |
| App to own node (Local Agent API) | unsigned DraftIntent, reads, webhook answers | app-scoped bearer capability (draft and read only) plus network membership [poc] |
| Node to signer (Unix socket) | exact canonical dispatch bytes, mandate chain; signature back | socket mode 0660, SO_PEERCRED uid; signer re-checks schema, chain to cold-root anchor, action, recipient, per-operation limit, expiry [spec p.366] |
| Node to mesh peers and ledger (WWAP) | signed envelopes, sealed door code | SLH-DSA over context M: suite, account, policy_epoch, audience, operation_id, nonce, validity [spec p.443]; no transport security |
| Sequencer to validators | proposed block | none trusted: validators verify each signature, re-execute, 2 of 3 sign |
| Owner console to ledger and nodes | mandates, epoch compare-and-swap, promotion approval, rebinding | cold-root signature; approval card built from validated action bytes [spec p.368] |
| Inspector to mesh and scenario runner | reads; trigger POSTs | no keys or write credentials; triggers CSRF-protected |
| Build pipeline | base images, wheels, liboqs source, htmx | classical TLS; digest-pinned images, hash-pinned wheels, pinned liboqs commit, htmx checksum [poc] |

### M.3 Attacker models

Proposed tests [poc]: P = in-process tier, S = stack tier, B = tests/boundary, RTn = Act 4 scenario n.

| # | Attacker | Mitigation | Residual risk | Test |
|---|---|---|---|---|
| 1 | Malicious listing content | stored as tainted Episode, autoescaped; proposer emits only typed DraftIntent; broker DENY on recipient, action, missing term_cid [spec p.367] | steers a poor but in-mandate booking [spec p.366] | RT1: DENY, zero signer calls |
| 2 | Compromised app container | image has no wwaa_core, liboqs, keys or socket; reaches only its node, draft and read scope | spends within mandate; sees stay details and door code; lies in its own UI; egress via edge | B: image contents, reachability matrix; S: over-budget draft denied |
| 3 | Compromised AI model | same rights as the app; output schema-validated (CLI-003) | as 1 and 2 | P: arbitrary drafts never yield an out-of-mandate signature |
| 4 | Compromised node process | holds no key; signer refuses out-of-mandate bytes; validators re-check epoch and mandate cap [poc] | signing oracle inside the mandate; reads or forges local memory; withholds messages | P: rogue socket client refused; over-cap posting rejected |
| 5 | Stolen hot key | mandate cap, actions, 7-day expiry; cold-root bump E to E+1; border and validators reject E; stale watermark gives INDETERMINATE [spec pp.111, 447] | spend before the bump; no theft detection; settled effects stand | RT3 |
| 6 | Malicious counterparty node | border verification; inbound stored, not believed; term_cid pin (CLI-013); contradictory signatures slashed up to bond | consistent lies about the physical world; withholding | RT4; P: term substitution (CLI-T04, T07) |
| 7 | One malicious validator | 2 of 3 threshold; double-signing one checkpoint_key is detectable [spec p.104] | reads the whole journal | P: 1-signature block rejected |
| 8 | Two colluding validators | none; detection only (third replica diverges) | arbitrary ledger rewrite | P: negative test documents the limit |
| 9 | Malicious sequencer | keyless; validators sign one block per sequence | censorship, reordering, stall; no failover | P: tampered block gets 0 signatures |
| 10 | Replay, downgrade on mesh | audience, nonce, operation_id, expiry signed; exact replay returns the original, changed body conflicts [spec p.496]; fixed suite per key role (CLI-015) | plaintext to every mesh member; no forward secrecy (CRY-017) | P: replay, cross-audience, suite swap; S: lost acknowledgement (FLW-T04) |
| 11 | CSRF, DNS rebinding | loopback bind; POST-only mutations; Origin and Host checks; CSRF token | any local process, user or browser extension | B: foreign Origin, bad Host, missing token give 403 |
| 12 | Tampered bundle import | signed manifest, Merkle root with leaf count; signatures re-verified; cold-root rebinding and writer fence; pending operations reconciled against the ledger [spec p.370] | omissions outside declared scope; plaintext bundle; both clients share authors (CLI-024) | Act 3; P: byte flip, dropped hold, stale bundle, live-writer race (CLI-T08, T09) |

### M.4 Non-claims

- Prompt injection is bounded by mandates, not solved [spec p.366].
- No conformance, endorsement, payment, token or post-quantum-security claim; V1 with partial V3 and V5 slices [spec p.460].
- Suites deviate from the spec's tiers [spec pp.442, 444]; liboqs's README advises against production use.
- Classical TLS at image build and plain HTTP between containers void any end-to-end PQ or no-ECC claim (CRY-016) [spec p.444].
- One machine, one Docker daemon, one kernel, one operator: common administrative control [spec p.241].
- Demo keys generated at start-up are not secrets; KNC is non-redeemable test credit.
- The cold-root device is a simulated, online process.
- 2 of 3 signatures is issuer finality, not Byzantine fault tolerant consensus [spec p.464].
- The watchtower enforces one mechanical predicate, capped at pledged cover; it proves contradictory signing, not damage [spec p.163].
- Lock and sensors are simulated; a shared static code is not person-bound access [spec p.279].
- Scenario 5 is one parameterised case, not Sybil resistance.

### M.5 Container hardening [poc]

| Plane | Settings |
|---|---|
| All | `cap_drop: [ALL]`; `no-new-privileges`; `read_only` root plus tmpfs `/tmp`; non-root `user`; `pids_limit`; `mem_limit`; no host bind mounts; no Docker socket |
| Signers | `network_mode: none`; key volume mounted nowhere else; socket volume holds only the socket; core ulimit 0 |
| Other protocol | internal networks only (edge added for inspector and owner console); one writable data volume |
| Application | own app network plus edge; no socket or key volume |
| Edge | ports as `127.0.0.1:PORT`; `enable_icc=false` |

Docker Desktop on macOS, read from this host's daemon (Engine 29.2.1, kernel 6.12 linuxkit, cgroup v2, seccomp builtin):
- **Enforced by the VM's Linux kernel:** capabilities, no-new-privileges, read-only root, user, cgroup limits, default seccomp, network none, internal networks, icc, named-volume modes, SO_PEERCRED.
- **Enforced by Desktop's host forwarder:** loopback binding.
- **Not enforced or absent:** AppArmor and SELinux (the daemon lists neither), user-namespace remap and rootless mode (container root is VM root), Enhanced Container Isolation (paid tier), POSIX ownership and Unix sockets on macOS bind mounts (hence named volumes only), any barrier against a macOS user who can reach the Docker socket.

### OPEN RISKS

- Edge is a non-internal bridge: its members get outbound NAT and, without `enable_icc=false`, reach each other's UIs including the owner console. Add a B test for no egress and no cross-UI reach; fall back to a single edge-proxy container if it fails.
- If the budget cap lives only in the node, a compromised node can overspend to the account balance; this appendix assumes validators re-check it.
- Loopback-only ports mean a real phone cannot connect; any LAN override is plain HTTP and must never include 8090.
- Start-up tokens appear in container logs, acceptable only under the "not secrets" non-claim.
- Signatures are 7,856 bytes (128s) and 17,088 bytes (128f): without a body-size cap and cheap pre-checks before verification, the border is trivially stalled.

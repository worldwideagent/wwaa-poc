# What changed for WWAA v5.6

OpenStay demonstrates one lost booking acknowledgement under
[WWAP-COMMERCE-CLOSE/1.0](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-731).
Use the [checkout walkthrough](CHECKOUT-5.6.md) to try it. The
[four-act story](DELIVERY.md) still runs on the PoC's own ledger.
There is no migration of existing journals, signed bytes, approvals or balances
between the two exercises.

## Source editions

| Source | Revision used for comparison | How to read it |
|---|---|---|
| [WWAA Master Specification v5.6](https://github.com/worldwideagent/wwaa-spec/tree/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6) | `af4baeabf8513842edb4bbfb9ea3acb21a863a7b` | Engineering Draft 0.1, 20 December 2026. The 748-page PDF is authoritative. Page anchors in the Markdown follow that PDF. |
| [Public client and SDK](https://github.com/worldwideagent/wwaa/tree/b1e6cb1d1dce2b01a604027f71ac1781d163a944) | `b1e6cb1d1dce2b01a604027f71ac1781d163a944` | `wwaa-sdk` 5.6.0. Its [commerce guide](https://github.com/worldwideagent/wwaa/blob/b1e6cb1d1dce2b01a604027f71ac1781d163a944/COMMERCE.md) describes a broker and separate owner journals. |

The [published checksums](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/SHA256SUMS)
identify the PDF, chapters and receipt schema. The public client's version preserves
earlier WWAP/5.3 framing and signed identifiers. Historical citations in the
[PoC decision register](../register/POC-DEC.md) and original design records still
refer to their source edition. A decision number in the PoC register belongs to
this project.

The local application package is `wwaa-app-sdk` 0.1.0 (`sdk/pyproject.toml`).
It exposes the generated Local Agent API v1 and the separate
`sdk/wwaa_app_sdk/closure.py` client. The public SDK is a comparison source.
OpenStay does not install it or call its broker. Use separate environments when
examining both implementations because both source trees define `wwaa_core`.

## Where the rules apply

| Draft provision | OpenStay behavior | Evidence still needed |
|---|---|---|
| [Chapter 38](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/38-cryptanalytic-resilience-and-v5-4-migration.md#page-481) and Chapter 36 cover fresh credentials, channels and migration. | The Compose story retains its SLH-DSA-SHAKE-128s/128f signatures, FrodoKEM fixture and plaintext internal HTTP. The standalone checkout uses a disposable Ed25519 key. | Neither path demonstrates the proposed fresh credential profile, channel protection or credential migration. |
| [Chapter 39](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-493) and Appendices BC–BF separate a protected claim from indexed backing, carry and restitution cover. | Checkout uses fixed test units. Compose uses hourly Q64.64 arithmetic, booked amounts and reference epochs. Its hold buffer and tariff offset are local rules. | Qualifying an indexed hold requires conserved backing lots, exclusive cover, floors through recovery and single-use fee credits. A local coverage warning cannot establish these. |
| [Chapter 40](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-732) separates status, execution, closure, compensation and replacement. | The checkout owner serializes one exclusive choice and all three roles in one transaction. In Compose, reconciliation of `QUOTE_ACCEPT` and `PAY_HOLD` no longer resends either instruction. | Compose cannot close a booking through the new adapter. Neither exercise proves closure across external owners, delegated children, offline queues or a payment rail. |

## Reading a checkout result

An empty lookup or expired deadline leaves the exposure unresolved. When close
wins before delivery, `FENCED_UNUSED` records refusal of later execution. When
execution wins, `EFFECT_FINAL` survives a close request. A separate reversal
records compensation as `EFFECT_REVERSED`. A successor needs a closed, current
predecessor and sufficient budget. Keep the original operation for review if an
owner cannot supply authoritative evidence.

The [draft receipt schema](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/conformance/receipts/receipt.schema.json)
describes one owner record. A structural match cannot authenticate the issuer,
check the journal, establish payment finality or prove interoperability.
OpenStay binds its records to local decisions and one fixture key. The
[public commerce implementation](https://github.com/worldwideagent/wwaa/blob/b1e6cb1d1dce2b01a604027f71ac1781d163a944/wwaa_core/commerce.py)
has its own signed commands, evidence packages, authority checks and handoff
procedure. OpenStay exports are for inspection. Neither the public SDK nor
Nomad is a supported importer for them.

## Evidence for release

The [acceptance cases](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-744)
CLS-T01 through CLS-T16 name scenarios. The [delivery map](DELIVERY.md) points
to the local tests and their limits. The specification's
[schema examples, broker exercise and finite model](https://github.com/worldwideagent/wwaa-spec/tree/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/conformance)
and the public SDK's tests are separate evidence. Before permitting automated
replacement outside this fixture, each adapter would have to show that every
execution path honors the same decision, recovery preserves it, and a single
successor has current authorization and funding.

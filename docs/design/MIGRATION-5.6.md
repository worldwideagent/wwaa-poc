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
| [WWAA Master Specification v5.6.2](https://github.com/worldwideagent/wwaa-spec/blob/a6e9373dbdadba383ea21aafdfb647f85a77ea82/docs/v5.6.2/wwaa-master-specification-v5.6.2.md) | `a6e9373dbdadba383ea21aafdfb647f85a77ea82` | Economic review draft, 21 December 2026. It keeps the 748 numbered folios of v5.6 and adds lettered folios such as 745a. This repository cites its folios. OpenStay does not implement the liquidity proposal in it. |
| [Public client and SDK](https://github.com/worldwideagent/wwaa/tree/21efdfcf00b59dc00aa3a50173e64051cf3590e8) | `21efdfcf00b59dc00aa3a50173e64051cf3590e8` | `wwaa-sdk` 5.6.2. Its [commerce guide](https://github.com/worldwideagent/wwaa/blob/21efdfcf00b59dc00aa3a50173e64051cf3590e8/COMMERCE.md) describes a broker and separate owner journals. |

The [published checksums](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/SHA256SUMS)
identify the PDF, chapters and receipt schema. The public client's version preserves
earlier WWAP/5.3 framing and signed identifiers. Historical citations in the
[PoC decision register](../register/POC-DEC.md) and original design records still
refer to their source edition. A decision number in the PoC register belongs to
this project.

`tools/ci/pins.json` records the source revisions. The documentation check
compares every link and checkout command with that file.

The local application package is `wwaa-app-sdk` 0.2.0 (`sdk/pyproject.toml`).
It exposes the generated Local Agent API v1 and the separate
`sdk/wwaa_app_sdk/closure.py` client. The checkout does not use the public SDK.
The separate [payment race](T17.md) runs that SDK's broker from the pinned
checkout in its own interpreter. Use separate environments when examining both
implementations because both source trees define `wwaa_core`.

## Changes for users of `wwaa-app-sdk` 0.1.0

| Before | Now |
|---|---|
| `reconcile_operation` could send a stored message again for some actions. | It asks for the outcome and sends nothing. Call `redeliver_operation` with the intent digest and `confirm_execute=True` for one more delivery. |
| A lost reply to a write surfaced as an `httpx` error. | `OutcomeUnknown` when the write may have arrived, `NodeUnreachable` when it was not sent. Both are `AgentApiError`. Reads still raise `httpx` errors. |
| `poll_once` moved the poller's cursor. | Only `commit`, `iter_events` and `handle_page` move it, after the event was handled. |
| An unknown response member or event kind failed the whole page. | The client ignores the member and passes on the kind. Requests stay closed. |
| The SDK changed the base address and headers of an `httpx.Client` that the caller supplied. | It leaves the client alone, uses the given `base_url` and does not follow redirects. |
| `ClosureClient.prepare` could not repeat a request after a lost reply. | Pass a stored `request_id`. The owner returns the operation that the first call created. |
| A refusal by the checkout owner lost its reason. | `ClosureRefused` carries `status_code`, `detail` and `operation_id`. It is still an `httpx.HTTPStatusError`. It stands for HTTP 4xx only. Any other failure is a plain `httpx.HTTPStatusError`, because the owner may have carried out the request. |

## Where the rules apply

| Draft provision | OpenStay behavior | Evidence still needed |
|---|---|---|
| [Chapter 38](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/38-cryptanalytic-resilience-and-v5-4-migration.md#page-481) and Chapter 36 cover fresh credentials, channels and migration. | The Compose story retains its SLH-DSA-SHAKE-128s/128f signatures, FrodoKEM fixture and plaintext internal HTTP. The standalone checkout uses a disposable Ed25519 key. | Neither path demonstrates the proposed fresh credential profile, channel protection or credential migration. |
| [Chapter 39](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-493) and Appendices BC–BF separate a protected claim from indexed backing, carry and restitution cover. | Checkout uses fixed test units. Compose uses hourly Q64.64 arithmetic, booked amounts and reference epochs. Its hold buffer and tariff offset are local rules. | Qualifying an indexed hold requires conserved backing lots, exclusive cover, floors through recovery and single-use fee credits. A local coverage warning cannot establish these. |
| [Chapter 40](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-732) separates status, execution, closure, compensation and replacement. | The checkout owner serializes one exclusive choice and all three roles in one transaction. In Compose, reconciliation only asks for the outcome of any action. A second delivery is a separate, confirmed request. | Compose cannot close a booking through the new adapter. Neither exercise proves closure across external owners, delegated children, offline queues or a payment rail. |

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
[public commerce implementation](https://github.com/worldwideagent/wwaa/blob/21efdfcf00b59dc00aa3a50173e64051cf3590e8/wwaa_core/commerce.py)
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

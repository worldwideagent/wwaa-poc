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
| `poll_once` moved the poller's cursor. | It leaves the cursor alone. Call `commit` once the events are handled. `iter_events` moves the cursor when the caller asks for the next event. `handle_page` moves it after each handled event, **and also past an event that failed ten times**, so that one bad event does not stop the feed. Such events are in `parked`, the latest 100, and only in memory: after a restart they are gone, and the feed does not bring them again. If no event may be lost, use `poll_once` and `commit`, or store the parked events. |
| An unknown response member or event kind failed the whole page. | The client ignores the member and passes on the kind. Requests stay closed. |
| The SDK changed the base address and headers of an `httpx.Client` that the caller supplied. | It leaves the client alone, uses the given `base_url` and does not follow redirects. |
| `ClosureClient.prepare` could not repeat a request after a lost reply. | Pass a stored `request_id`. The owner returns the operation that the first call created. |
| A refusal by the checkout owner lost its reason. | `ClosureRefused` carries `status_code`, `detail` and `operation_id`. It is still an `httpx.HTTPStatusError`. It stands for HTTP 4xx only. Any other status is a plain `httpx.HTTPStatusError`, because the owner may have carried out the request. The same holds for a lost connection (`httpx.TransportError`) and for an answer that cannot be read (`ValueError`). Read the operation's status before a new request. |

## Changes to holds on the Compose ledger (hold rules version 2)

**An existing Compose stack cannot be continued.** Its genesis and journals were
made under the earlier rules. The services refuse them at start and say why. A
bundle exported from such a stack is refused at import, with the general message
that its verification failed. There is no conversion, and nothing guesses from old
postings which rule applied. Begin again with fresh volumes. This deletes the
demo's data, and the command depends on how the stack was started: `make down
VOLUMES=1` for the stack of `make up` and `make web`, `make demo-down RUN_ID=…` for
an isolated run. To look at an old history, use the revision that wrote it.

| Before | Now |
|---|---|
| A breach refund restored only what the hold held after its last payout. After an early disposition of a disputed slice the payer lost the decay from before it, although the seller's lien covered that. | A hold keeps its original reference. The rest of the hold gets its full share of the loss back from the lien. |
| After the time limit, the payer's rebate came before the awards. A disputed slice could be paid short while the hold still had carry. | The awards come first and are paid in full while the hold can fund them. The payer gets what is left. |
| The payer's carry and the seller's lien lasted to the time limit. | They last through the claim window as well. A line with a window therefore locks a little more. The damage hold of the first act now locks 100.089514 KNC. |
| Time limit and claim window had no upper bound. | Together they are at most 8,760 hours in this ledger. |
| If the hold could not pay all awards, one side bore the whole gap. The effects of the transaction called it `shortfall`. | The hold ends as `COVERAGE_BREACH`, not as settled or released. What is there is split over all awards in proportion. `coverage_breach_open` in the effects names the open amount, and `open_claims` on the hold names each claim. Nothing pays a claim later. |
| A dispute made the seller's fault cheaper: a breach refund restored the payer's loss from the seller's lien, a disposition did not. | A disposition can name the payee of the hold in `fault_authority_id`. The lien then restores the payer's share of the loss. If only a part of the hold was disputed, the payer can get less than a refund of the whole hold gives: at most one unit (0.000001 KNC) less for each such disposition. The seller keeps the unit, and no claim is recorded. This departs from HLD-007, HLD-010 and HLD-012 (pp.502–503). Without the field nothing changes. |
| A mandate for disputes let the seller's agent admit a fault of any cost without its owner. | The record names the highest cost in `max_fault_cost`, and the ledger refuses to book more. The agent admits the fault alone only if that amount fits into the mandate's limit. Otherwise the owner is asked, and the approval page shows the fault and the amount. |
| The node calculated the figures of a closed hold from the terms. A divided hold read as returned in full. | The figures come from the ledger's postings. `RELEASED` events of a divided or refunded hold also carry `payee_amount`. A share of the rights fee that the payer earns no longer lowers the reported cost. The ledger names the payer's part in the new field `payer_amount` of `/ledger/v1/journal`. **Update the ledger, the nodes and the inspector together.** An older node or inspector refuses the page of a newer ledger, with an error that names the field. A newer node reports no figures for a hold that an older ledger closed, and writes a warning. Neither shows a wrong cost. |
| Without a verified checkpoint, `receipt.final` named an unverified one. A stop of the node could lose the event or send it twice. | The event waits for a verified checkpoint. It is saved together with the stage of the payment, once. A `hold.updated` event is likewise saved once, together with the new state of the hold. |
| `hold.updated` always said `verified: true` and named the checkpoint number from the ledger's health answer, which nobody had checked. | `state: OPEN` says `verified: false` and names no checkpoint. A closed hold is told once the node has checked a checkpoint that covers its postings. An application must not read `verified: false` as a reason to ignore the event. |
| `policy.epoch_changed` always said `verified: true` and named the checkpoint number from the ledger's answer to the change, which nobody had checked. | It says `verified: true` only with a checkpoint that the node has checked, otherwise `verified: false` and no checkpoint. |
| A closed hold, `receipt.final` and `policy.epoch_changed` could rest on an older checkpoint than the node had already accepted for an account status. | Such a checkpoint is refused. The event of a closed hold and `receipt.final` wait for a newer one. |
| A stop of the node could lose `policy.epoch_changed` or send it twice. | The event is saved together with the mark that the change is applied, once. |
| A node could sign two different statements about one observation: after a stop directly after the signature, or with two drafts at once while the ledger epoch moved on. The ledger takes that as proof against its owner. | The node saves its statement together with the signed operation, and only one request at a time signs a statement. A later draft for the same observation signs the same statement again. At its start the node also enters signed statements that an earlier version left out. If an earlier version has signed two, the owner gets a warning and `operation.updated`, and the second one is not sent again. |
| If the statement of the other party arrived while the node prepared its own, the node could sign and store its own instead. The signature of the other party was lost, and the observation could not settle the hold. | The node looks again before it signs, and signs the statement that has arrived. |
| If the node stopped after it had stored an operation and before it had signed it, and the application never sent the same draft again, the operation stayed `RESERVED` for ever. It used up a part of the owner's limit, and the account could not be exported to another client. | A status poll ends such an operation when its draft expires, as `DENIED` with `MANDATE_EXPIRED`. An export of the account ends all of them, with `WRITER_FENCED`. The reserved amount is free again, and the application gets one `operation.updated`. Nothing is sent for an operation that has ended. One with signed bytes never ends like this. An operation that an earlier version left has no stored expiry and ends only with the same draft or with an export. If two equal payment drafts at once made an earlier version refuse the operation and keep its reservation, that reservation stays. |
| If the payee's node stopped directly after it had stored both signatures of an observation, or could not read the status or the ledger at that moment, nobody submitted the settlement. The payee got the money only when the hold ended in another way. | The next status poll submits it, once. At its start the node looks for such observations, also for those of an earlier version. |
| An operation that was evaluated again before its signature, for example after a stop of the node, kept the intent digest and the epoch of its first evaluation. The signer's log names the intent that was signed, so the audit of the first act failed. `redeliver` could also refuse the digest that the node had given in its answer. | The operation names the intent digest and the epoch of the evaluation that was signed. Both are saved together with the signed message and never change afterwards. Operations that an earlier version has signed are not corrected. |
| Terms with a rights fee of zero were accepted. The settle default of such a hold then failed and stopped the clock. | Such terms are refused when a line of them can settle. |
| The settle amount of a late slice was its decayed balance. | It is the principal of the slice. |
| The ledger accepted a slice freeze with a balanced pair of postings from older blocks. | A freeze carries no postings. |

`genesis.ledger.hold_rules_version` carries the version. It is also part of the
execution domain, so signatures from an older ledger do not verify in a new one.
In the four-act story only the amounts of the damage hold change, and the totals that contain it.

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

# Delivery and verification map

This map follows the [plan](PLAN.md), [rulings](RULINGS.md) and [original test matrix](notes/reference-C5-test-matrix-and-how-each-milestone-is-verified.md).
Paths start at the repository root. The checks below describe what a run can establish.
See the [limitations](../../LIMITATIONS_AND_RECONCILIATION.md) for departures from the design and [security notes](../../SECURITY.md) for trust assumptions.

## Standalone checkout and agent changes for v5.6

Start with [booking recovery](CHECKOUT-5.6.md) for the local commands and
[the source comparison](MIGRATION-5.6.md) for the pinned draft and public
SDK. The checkout uses its own journal. The Compose checks and timings below
cover a different workflow.

| Check | What it exercises | Limit |
|---|---|---|
| `tests/protocol/commerce_close/test_closure.py`, CLS-T01–T08 | Delayed execution, lost replies, close races, explicit dispatch, owner completeness and restart. | All roles share one transaction. The writer witness must remain current. There is no delegated or offline executor. |
| Same suite, CLS-T09–T14 | Charge versus close, partial reversal, competing successors, receipt binding, export and conflicting evidence. | One fixture key signs all three roles. Export checks local state. No second client takes over the checkout. |
| Same suite, CLS-T15–T16 | Unresolved exposure, deadlines and further checks. | Fixed credits only. No indexed backing, third-party continuations or independent reviewer. |
| `tests/apps/openstay_host/test_closure_ui.py` | Host opt-in, status reads and explicit closure through the SDK. | An in-process HTTP transport tests the UI contract. Use the walkthrough to exercise the listener. |
| `tests/protocol/node/test_r10_operation_status_scope.py` | A lost `PAY_HOLD` submission remains unknown after connectivity returns. A different account's same operation identifier cannot resolve it. | This covers the existing node's reconciliation path. It cannot release a pending booking or authorize a replacement. |
| `tests/protocol/node/test_r2_durability_and_idempotency.py` and `test_r13_ledger_wait_and_pending_sync.py` | Restart after signing retains the reservation. Delayed delivery of the original payment can settle without a second submission. | The original payment still needs to reach its owner. |

On 21 December 2026, `make checkout-check WWAA_SPEC_DIR=../wwaa-spec/docs/v5.6`
verified the downloaded receipts against the pinned schema. A delayed delivery
left host A's refusal unchanged. The booking at host B and its partial refund
left 8 of 10 credits available. At a 375 CSS pixel viewport in Chromium, all
seven sampled screens fit the viewport and passed the touch target checks.
Four temporary journals created with `f4a3d3f` retained their recorded history
and balances when reopened, covering pending, fenced, paid and reversed orders.

The CLS identifiers refer to local cases derived from the draft. The acceptance
criteria also require adapter-specific evidence for each actual owner, its
execution paths, recovery and funding. No result in this map establishes
interoperability with the public SDK.

## Compose milestones

Start with `make setup` to build and check images. Use `make demo` for the first booking
or `make story RUN_ID=story` for all four acts. Each starts a fresh isolated project.
`tools/demo_stack.py` runs the exact Act 1 audit before continuing the story.
The standalone `make audit` expects a history ending at Act 1.

| Milestone | Implementation | What to verify and where coverage ends |
|---|---|---|
| M1 · Booking | `scenarios/narrative/act1.json` drives the guest and host through approval, quote, hold, sealed access and checkout. The apps reach the node through `sdk/wwaa_app_sdk/`. | `make test-stack` adds SDK checks in `tools/live_acceptance.py`, including denial and lost-acknowledgement recovery. `tests/protocol/act1_audit/verify.py` checks signatures, postings and recipient records. The access code and payments are simulated. |
| M2 · Licensed procedure | `apps/turnover_oracle/` publishes Maya's module and bill of materials. `protocol/wwaa_services/agent_node/runtime/procedures.py` handles promotion. `protocol/wwaa_services/ledger_node/rights.py` validates signed rights and use records. | `tests/protocol/node/test_m2_promotion.py` and `tests/protocol/ledger_service/test_act2_royalty.py` cover approval and a single-block 70/28/2 allocation of 10 KNC, including the labs' 60/40 split. The story uses one configured procedure. |
| M3 · Transfer | `scenarios/narrative/later.py` freezes 50 of 400 KNC. The runner stops the old guest, node and signer before Nomad imports. `protocol/wwaa_services/agent_node/runtime/transfer.py` and `protocol/wwaa_verify2/bundle.py` check the transfer. | `tests/protocol/ledger_service/test_act3_rebind.py` and `tests/verify2/test_import.py` cover fencing and verification. The story requires matching reports, reconciliation, a 350 KNC payment and a jointly authorised refund of the live remainder. It uses a preconfigured destination and does not exercise fresh access delivery to Nomad. The export contains readable private data. |
| M4 · Six drills | `scenarios/control/` invokes `protocol/wwaa_services/drills/`. The watchtower checks contradictory signed observations. The paired simulation compares a sham refund with an idle control. | `tests/protocol/drills/` covers the checks. The story requests each result through the control page. A passing result can mean an accepted but unprofitable transaction. The running drills use disposable 128s validator keys. Offline tests can select 128f for the isolated journals. |
| M5 · Hardening | See [test tiers](TEST-TIERS.md), [Act 1 mobile checks](ACT1-MOBILE.md), `tools/mobile_audit.cjs` and `deploy/edge/profiles.py`. | `make test` times the fast tier. `make test-all` runs the full offline suite. The browser check samples the six remaining interfaces after transfer. `tests/boundary/topology/test_profiles.py` and `tests/apps/wwaaa_client/test_live_adapter.py` cover configuration and simulated responses. Physical phones, live models and transient UI states need separate checks. The timings below exceed the target. |

The final `tools/story_audit.py` uses `tests/protocol/story_audit/verify.py` to check
the three bookings against signed checkpoints, postings, the original hold and budget
references. It checks the audience and recipient of each signed mandate, including
the zero-spend consultation. A saved run from before the change to single-recipient
grants will fail this stricter check. Count authorisations, rights registrations, clock advances and settlements
on that ledger. Drill journals have separate histories. Ruling 22 treats nine blocks
as a target. Measure startup, ready-stack narrative and audit time separately.

## Boundary rules

`make boundaries` runs static, manifest, Compose rendering and image checks.
Use `make test-stack` for isolated runtime probes after the first audit and a separate
hooks-off check. The [boundary register](../../BOUNDARIES.md) gives individual commands.
Runtime source names below are relative to `tools/stack_probe/`.

| Rule | Check | Scope |
|---|---|---|
| 1 | `tools/boundary_static.py` and `make images-check` | Distribution allowlists and installed packages and import names against image locks. |
| 2 | Import contracts and `tests/boundary/canaries/` | Project dependencies, SDK isolation, secret operations and harness imports. |
| 3 | `make smoke`, `make images-check`, `topology.py` | Base and deployed image contents, forbidden libraries and running mounts. |
| 4 | `tools/ast_lint.py` and the node's `gate_runner.py` | App and SDK cryptography, money and template restrictions. Node-issued identifier checks cover selected fields. |
| 5 | `tools/vocab_lint.py` and `tests/protocol/contracts/` | Protocol vocabulary and generic actions. Other-domain payload tests leave a full second-domain deployment untested. |
| 6 | `tests/protocol/gate/test_properties.py` and `tests/protocol/node/test_stage5_6_invariance_promotion_inspect_hooks.py` | Mutate application terms and compare decisions, signer context and postings in process. Content identifiers change. |
| 7 | `deploy/services.manifest.json` and `topology.py` | Declared services, hardening, network membership, volume holders and default loopback publication. |
| 8 | `network.py` | DNS, TCP matrix and default routes. The external connect probe is opt-in. |
| 9 | `listeners.py` | API and border separation, token isolation, runner access and exposed capabilities. |
| 10 | `signer.py` and `tests/protocol/node/test_stage2_mandate_gate_counters.py` | Match envelope signatures to ALLOW decisions by intent. Check counter changes in denial fixtures. |
| 11 | `pages.py` | Script policies, origin, CSRF and approval code enforcement, inspector methods and unchanged checkpoint on reads. |
| 12 | `make contracts-check` and `tests/protocol/api_contract/test_openapi_contract.py` | SDK and schema regeneration, registered routes and snapshots. Historical additive compatibility needs separate review. |
| 13 | `python3 tools/boundary_static.py --only guests` and the Act 3 walk | Compare files and Python bodies across the guest apps. They share the SDK, node implementation and vendored htmx. The walk does not replay Act 1 through both against identical image digests. |
| 14 | `hooks.py` | Listener scope, token, closed commands, journaled forward clock, banner and disabled state. |
| 15 | `amounts.py` | Compare marked amounts on crawled pages with the node's exact display strings. Unmarked values and unreached states remain outside the comparison. |

## Live boundary results

On 20 December 2026, `make test-stack` completed nine SDK checks, the Act 1 audit
and **27 runtime probes** across two disposable projects. The audit replayed eight
checkpoints and verified 24 validator votes. Both projects from the successful run
were removed. The external connection test was left off.

| Area | Observed on the local stack |
|---|---|
| Isolation | All 24 containers matched the project manifest. The 3,655 DNS and TCP checks matched the expected connectivity. Seventeen workloads had no default route. |
| Access | 24 disallowed API and border connections were refused. All 16 token checks passed. The scenario runner had no token file and could reach none of the 24 private endpoints tested. |
| Signing | Nine envelope audits matched nine ALLOW decisions. All 13 signer operations matched their socket permissions. |
| Web pages | All 63 pages across seven origins passed the navigation and script checks. The console rejected six invalid submissions. The inspector rejected 30 writes and left the checkpoint unchanged after 20 reads. |
| Demo controls | All 95 network checks and six authentication and command checks passed. A backward clock move left no journal entry. A forward move added exactly one. All five listeners were closed with controls disabled. |
| Displayed amounts | 59 displayed amounts matched the node strings in the pages reached. Nomad displayed no amounts at that stage. |

An earlier run found two links from the control board to the guest and Nomad apps.
The board now shows selectable addresses and the same-origin policy is unchanged.
A Docker disconnect interrupted the next attempt before the clock test. The probe
now retries the setup read once for that connection error. It never retries the
clock submission and still reports an incomplete check if the read fails again.

Across 19 targeted offline packages, 1,678 tests passed and two standalone scenario
simulations had their expected failures. Counts use the final result for each package.
The checks included all four apps, the node, gate, signer, owner console, verifier,
protocol border, controls, drills, audit, acceptance, runner, documentation and boundary
packages. Image checks covered all ten locked images and caught both planted violations.
Static checks caught all twelve invalid import samples. These are local checks under the
[documented trust assumptions](../../SECURITY.md).

## Work and elapsed time after the boundary changes

A fresh four-act run on 20 December 2026 completed all 158 steps without intervention.
The machine was an older Intel Mac running other jobs and three existing demo projects.
Compose started one service at a time. Startup took 226.33 seconds. On the ready stack,
Act 1 took 76.87 seconds and all four acts took **444.41 seconds**. The first and last
audits took 21.46 and 53.17 seconds separately. Service image builds are excluded.

| Measure | Earlier three runs | Fresh run |
|---|---:|---:|
| Four acts on a ready stack | 605.88 s median | 444.41 s |
| Later clock advances | 7 | 4 |
| Owner approvals | 8 | 9 |
| Booking checkpoints | 32 | 30 |
| Verified validator votes | 96 | 90 |
| Transactions | 267 | 267 |
| Postings | 71 | 71 |
| Final logical hour | 248 | 248 |

This run took 26.7% less time than the earlier median. Variable load and the single
new sample limit what can be inferred about repeatable speed. The original targets of
60 seconds, nine blocks and six approvals remain open.

* Combining adjacent advances saved three signed rounds while preserving the hourly
  ledger transitions. The separate verifier grant added one signed round. The final
  replay checked the signed recipients, all three bookings, royalties and the transfer.
* The six isolated drills took 58.02 seconds. Three independent voters can sign in
  parallel after replay. Each vote is still verified. The booking ledger uses its
  existing separate validator services.
* A two-offer test with a duplicate advert counted one episode query, one event
  feed read and one fetch of each distinct term per request. A second request fetched
  fresh data. The guest inbox can now wait a second for events and back off on errors.
* A hold list reuses the matching response from the same synchronization pass.
  Background synchronization skips a terminal hold after its event has been delivered.
  A direct list still checks the ledger and omits mismatched records.

The follow-up read-only mobile check covered 36 pages, 549 controls and 131 local
requests at 375 × 812 in Chromium. There were no layout, request or script failures.
The retired guest and transient approval forms were outside this final-state check.

## Three consecutive four-act runs

Before the boundary changes on 20 December 2026, each fresh `make story` run completed all 158 scripted page steps,
including the six control results, with no intervention. The two existing demo projects
remained online. Each run used separate volumes and ports. Times are in seconds.

| Run | Startup | First audit | Four acts on ready stack | Final audit |
|---|---:|---:|---:|---:|
| 1 | 147.05 | 27.85 | 600.04 | 38.21 |
| 2 | 152.70 | 23.25 | 637.82 | 35.54 |
| 3 | 158.38 | 23.63 | 605.88 | 40.41 |

The median story took **605.88 seconds** excluding builds, startup and both audits.
Each final replay verified 32 checkpoints, 96 validator votes, 267 transactions
and 71 postings. The story included eight owner approvals. That is above the
original plan's budgets of 60 seconds, nine blocks and six on-stage approvals.
The booking ledger includes signed clock advances, publication, promotion and
a replacement mandate after import. The isolated drill checkpoints are excluded.

## Timing and test results

On 20 December 2026, `make test` selected 1,953 tests across 32 packages. The final run
reported zero test failures, errors, stale selections or unknown counts. It took 394.16
seconds, so the command failed the 60-second limit. The other 893 tests belong to the
full tier. The complete full tier was outside this measurement.

Three earlier timed runs took 378.25, 390.28 and 396.88 seconds. They exposed a settlement
lookup that needed the ledger's terms ID, unused vocabulary exceptions and an inspector
test that assumed all three votes would always arrive within the normal quorum window.
The test fixture now waits for all three genuine signatures when setting up that case.
The deployed sequencer still requires two valid votes out of three.

## Initial integration on 19–20 December 2026

The isolated run kept the original booking available. The first replay verified 8 checkpoints,
24 validator votes, 108 transactions and 33 postings in 32.11 seconds. Each transaction
balanced per asset. The inspector rejected an altered block.

The second act took 223.62 seconds. Maya's page showed 7.000000 KNC for the publisher,
1.680000 and 1.120000 for the suppliers and 0.062350 for the reserve. Sam then disputed
50 KNC of a 400 KNC stay. The script checked that the old app, node and signer had stopped
before Nomad imported the wallet. The two verifiers agreed. Nomad reconciled the original
payment, requested narrower authority, checked out and requested a refund. Alex co-signed.

The first three-booking replay took 53.20 seconds. It verified 39 checkpoints, 117 votes,
267 transactions and 71 postings, including the original payment, transferred budget,
royalty and dispute. Repeat this read-only check with `make story-audit RUN_ID=story`.
The initial run continued from two verified points after a clock timeout and a slow quote
lookup. The eight-hour wait in that run used eight signed advances. Current code uses one.
The checkpoint count and timings describe that run only.

All six control buttons returned the expected outcomes. The running actor used disposable
128s validator keys. Its contradictory-observation cases went through the sequencer's
evidence and reserve calculation. A second replay after the drills took 41.75 seconds
and found the same 39 checkpoints, 117 votes, 267 transactions and 71 postings.

The static checks kept all 16 import contracts and caught all 12 planted import
violations. The final image check matched all ten images and caught both planted
package violations. Both optional profile renderings passed `docker compose config --quiet`.
The profile checks used a simulated model and left the LAN relay off.

### Mobile evidence after the transfer

On 20 December, Chromium 161.0.8219.4 used a 375 × 812 CSS pixel viewport with touch
emulation. The initial check covered 36 pages, 586 controls and 129 local requests. The
final check after the third uninterrupted run covered the same 36 pages, 559 controls
and 133 local requests. Both reported no horizontal overflow, undersized tap targets,
blocked requests, HTTP errors or page exceptions. The inspector showed why Sam's retired node
was unavailable. It rejected a changed body and flagged a changed vote, then accepted
the unchanged checkpoint.

| Surface | States | Coverage |
|---|---:|---|
| Nomad | 9 | Import, authority, search, stay, access, checkout, dispute, receipt and home |
| Host | 5 | Listings, calendar, stays, procedures and earnings |
| Publisher, owner and control | 3 | Publisher home, owner inbox and control page |
| Inspector | 19 | Journal, accounts, blocks, effects, hooks, royalty, node views and verification |

To repeat the read-only checks, run `node tools/mobile_audit.cjs story` with
`playwright-core` available to Node and a local Chromium installation. Set
`WWAA_CHROMIUM` to the executable path if needed. The tool blocks writes and traffic
outside the selected run's local origins. The guest is offline after transfer.
See the [first booking walk](ACT1-MOBILE.md) for the original guest and approval forms.
The later audit covers final states and excludes temporary forms shown only during a
transfer, physical phones and assistive technology.

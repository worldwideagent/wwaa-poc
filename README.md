# wwaa-poc

OpenStay is a rental booking proof of concept from the publisher of WWAA. It demonstrates when a guest can book again after losing an acknowledgement. The local checkout implements part of [WWAA v5.6 Chapter 40](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md). OpenStay is not a reference implementation and has no affiliation with Airbnb, Mozilla or NIST.

Try the [proposed CLS-T17 payment race](docs/design/T17.md) with separate simulated owners and two competing clients. This experiment requires a pinned public SDK checkout.

Try [service discovery for OpenRide, OpenStay, OpenMarket and OpenWork](tools/service_examples/README.md). The offline examples show when to hide a stale offer and how to confirm its withdrawal. They use a separate public SDK checkout and leave the booking demo unchanged.

## Try a lost booking acknowledgement

After the [one-time Python setup](docs/design/CHECKOUT-5.6.md#run-locally), use `make checkout` to open a fresh example or `make checkout-check` to exercise it automatically. Each command uses two free loopback ports. The [walkthrough](docs/design/CHECKOUT-5.6.md) shows how to reserve credit, delay delivery and close the order before the host sees it. Try the delayed order after closing it, then book with a different host. You can export signed records for order, inventory and payment directly from the stay screen.

One local authority controls all three roles and the disposable test credits. The walkthrough includes the commands for the checkout and its regression tests. The Docker story below uses a separate ledger. Its agent node now checks uncertain quote acceptances and payment holds without resending them.

The [v5.6 migration notes](docs/design/MIGRATION-5.6.md) pin the specification and public `wwaa-sdk` 5.6.2 sources and compare them with OpenStay's own `wwaa-app-sdk`. See [limitations](LIMITATIONS_AND_RECONCILIATION.md) for outstanding work.

## Status

The milestone labels come from `docs/design/PLAN.md`. They describe the intended scope. The table below separates implemented features from the remaining review and test work.

**Act 1 runs end to end on the stack.** The four-act story also passed all 158 page steps and the automated stack audit of all three bookings. Sam books Alex's flat, Maya earns a fee for a licensed procedure, and Sam transfers a disputed stay to Nomad. The original guest app, node and signer stop before Nomad takes over. A separate control page runs six isolated drills. The [delivery map](docs/design/DELIVERY.md) records the evidence and which checks are still open. Use disposable demo data only.

## Run the Docker demo

Use Docker with Compose, Make, and Python 3.9 or later. From this directory, run `make setup` once to build and check the pinned images and measure the cryptographic primitives. This step needs Internet access. After setup, run the story offline with one command.

```sh
make demo
```

The command starts an isolated Compose project, prints seven local URLs, runs the 50 steps through the web pages, then checks the stored evidence. It leaves the completed booking open for review. Use the printed URLs in Chrome or Firefox. Startup, story and verification use separate timings.

On 19 December 2026, with another demo running, startup took **118.91 s**, the story **76.98 s** and the audit **18.05 s**. The story exceeded the 60-second target. Eight checkpoints included 24 validator votes. The audit also verified two bootstrap signatures, two owner mandates, 11 delegate signatures and three SPINE signatures. All 108 transactions balanced, and the 33 postings reproduced the account balances.

| Command | Purpose |
|---|---|
| `make audit` | Check the same run again without changing it. A missing record, invalid signature or difference from journal replay fails the command. |
| `make test-stack` | Exercise the real app SDKs, owner approvals, rejected draft, lost acknowledgement, settlement and boundary probes in temporary projects. |
| `make demo-web RUN_ID=walk` | Start with empty pages for the [manual walk](#walk-act-1-yourself). Use the printed URLs. |
| `make demo-act1 RUN_ID=walk` | Drive the script on that fresh stack. Use this before making any manual changes. |
| `make demo-down` | Remove the default managed demo and its volumes. Add `RUN_ID=walk` to remove the manual run instead. |

**Run isolation.** Starting `make demo` or `make demo-web` replaces only the managed run of the same name (default `demo`). A different `RUN_ID` preserves the previous run. Each has a separate subnet, fresh volumes and free loopback ports. Its local selector is under `run/` (not in repository). The ordinary `make web` project and its data stay in place. Run the checks sequentially on a resource-constrained machine. Rebuild service images with `make images` after local source changes.

On 20 December 2026, `make test-stack` passed all nine live SDK checks, the first booking audit and 27 runtime probes across two fresh projects. These included the 95 network checks for enabled demo controls. With controls disabled, all five control listeners were closed. See the [boundary results](docs/design/DELIVERY.md#live-boundary-results).

Browsers share cookies between ports on the same hostname. Use a separate browser profile or private window for a second run to keep forms and approvals independent.

## Follow all four acts

After setup, use `make story RUN_ID=story` for the longer sequence. The separate run name keeps the default Act 1 booking available. The command rebuilds local service images, checks the first booking before advancing the clock and ends with an offline replay of all three bookings. Use `make demo-down RUN_ID=story` to remove the story project and its data. Use `make story-audit RUN_ID=story` to replay the completed three-booking run without changing it. The standalone `make audit` expects the first booking's exact history.

On 20 December 2026, the latest run completed all 158 steps in **444.41 seconds** on a ready stack. The earlier three-run median was 605.88 seconds. Other jobs shared this Mac, so use the [timing report](docs/design/DELIVERY.md#work-and-elapsed-time-after-the-boundary-changes) for the measured work, audit counts and remaining targets.

1. **Book a stay.** Start with the same guest, host, owner approvals and checkout as the five-step walk below.
2. **Pay the publisher.** Maya publishes a checkout procedure and its bill of materials. Alex validates it and requests owner approval. A separate approval lets Alex consult Maya with zero spending authority. The second booking includes a 10 KNC fee. After a signed consultation and checkout, Maya's earnings page shows 7 KNC for Maya, 1.68 and 1.12 KNC for the two upstream labs, and 0.062350 KNC for the commons reserve. The other 0.137650 KNC of the commons share covers decay.
3. **Move a disputed stay.** Sam freezes 50 KNC of a 400 KNC booking and requests an owner-approved transfer to Nomad. The two import verifiers must agree on the same report. The ledger can then pay Alex the undisputed 350 KNC and return the remaining live balance to Sam on a jointly signed disposition.
4. **Try six attacks.** The demo controls exercise prompt injection, delegated authority, retired keys, conflicting observations, a sham booking and rights restrictions. Each drill uses isolated fixtures. Their accounts and signed checkpoints stay separate from the three bookings shown by the inspector.

**Keep the Nomad export private.** The downloaded JSON exposes account and activity data to anyone who has the file. Keep the file local and delete it after the exercise. The scripted transfer stops Sam's original app, node and signer before importing. Use Nomad to view Sam's stay after that step.

The [architecture](ARCHITECTURE.md) describes the evidence for each step. The [limitations](LIMITATIONS_AND_RECONCILIATION.md) explain the scope of the transfer, the isolated drills and the remaining performance checks. The [delivery map](docs/design/DELIVERY.md) links each milestone and boundary rule to the code and checks.

## Implementation status

| Milestone | State | Scope |
|---|---|---|
| M0 | Exists | Repository skeleton, base-image recipe, pinned dependencies, and liboqs start-up self-test |
| M0 | Exists | SLH-DSA and FrodoKEM primitives, sealed-box primitive, benchmark, and crypto tests |
| M0 | Exists | Independent verify-only JCS, digest, Merkle, report, and SLH-DSA verification primitives with NIST known-answer vectors |
| M0 | Exists | Integer demurrage, hold, dispute, bond, and royalty arithmetic with golden numbers and property tests |
| M0 | Exists | Core record types, canonical JSON, digest tags, closed registries, wire schemas, and signer and ledger contracts described in `docs/design/CONTRACTS.md` |
| M0 | Exists | Static plane-map, dependency, import, AST, vocabulary, and htmx checks with canaries and `BOUNDARIES.md` |
| M0 | Exists | Immutable story fixtures and the exact scenario-string checker |
| M0 | Exists | Compose topology (`docker-compose.yml`, `deploy/`), per-plane service images and recorded-stub SDK tests in `tests/e2e/` |
| M1 | Exists | Guest app (`apps/wwaaa_client/`) and OpenStay Host (`apps/openstay_host/`) wired to their owner nodes through `sdk/wwaa_app_sdk/`, with standalone sample-data ports for local/unit use |
| M1 | Exists | Demo control page (`scenarios/control/`) wired to live node and sequencer hooks under `make web` (fails closed under plain `make up`), with an in-memory port for local/unit tests |
| M1 | Exists | Node-connected Act 1, signed settlement, offline journal replay and live SDK checks. The 375 × 812 browser evidence is in [the mobile report](docs/design/ACT1-MOBILE.md). |
| M2 | Implemented for one seeded module | Turnover Oracle, owner-approved promotion, signed use, fee allocation and a publisher earnings view. The public-page run verified the four credits on Maya’s settlement screen. |
| M3 | Limited transfer | One disputed stay, a cold-approved writer change, dual verification and a bilateral refund. See the [transfer limits](LIMITATIONS_AND_RECONCILIATION.md#known-weaknesses) before handling a bundle. |
| M4 | Isolated drills | Six predefined cases use local fixtures. The bond and sham-booking checks use their own journals and validator keys. |
| M5 | In progress | The documentation checker reads the documents listed in `tools/docs_check.py`. The browser checks covered 55 Act 1 walk states and 36 pages after transfer. Timing targets and transient mobile states remain open. The optional profiles have configuration and simulated-response checks only. |

## Optional phone and local model profiles

Both profiles are off by default and outside the acceptance runs. The standard Compose profiles start only their relays. To connect the apps as well, generate **one** separate Compose configuration after `make setup`. These commands only write a file. Replace the example with the Mac's private IPv4 address or an exact, already installed Ollama model name.

```sh
mkdir -p run
python3 deploy/edge/profiles.py --lan 192.168.1.42 > run/phone.json
# Or, for the local model
python3 deploy/edge/profiles.py --ollama example:local > run/model.json
```

**Phone access uses plain HTTP without a login.** Anyone who can reach the three app ports can act as a demo user. Use only an isolated, trusted network and disposable data. The phone origins in this example are `http://192.168.1.42:9081` for the guest, port 9082 for the host and 9083 for Nomad. Open the owner console on the Mac at `http://owner.localhost:8088` to approve pending requests. Controls, publisher, inspector and owner console stay on loopback.

**Model access sends data to a local process.** The guest checks the selected model at startup through `ollama.internal:11434`. Search goals, listing text and quote summaries go to the model on a guest action. The banner identifies the model. A failed request or unusable response submits no draft. The scripted demo remains the reproducible evidence.

To opt in, use the generated file in a separate project with the default loopback ports and subnet available. For the phone profile, run `docker compose -f run/phone.json up -d --wait --no-build --pull never`. Stop that project with `docker compose -f run/phone.json down`. For the model profile, use the generated model file in both commands. Both configurations disable demo hooks. These checks have not been exercised on a real phone or against a live model.

## Individual build and test commands

The base images need Docker. `make base` builds all five base images and uses the network for the pinned source and package downloads; later commands use the local images without network access.

- `make smoke` runs the liboqs self-test and checks that the app base image contains no protocol crypto material.
- `make images` builds the per-plane service images offline from the local base images; `make images-check` verifies built image contents against `deploy/images/contents.lock.json`.
- `make up` starts the node-connected compose stack from built images with demo hooks **off** (the control page fails closed with an empty token); `make down` stops it.
- `make down VOLUMES=1 && make web` starts the demo-ready stack with hooks **on** and a random per-run bearer token passed as container environment (visible to `docker inspect` on the host; switching hooks mode or resetting the demo needs `make down VOLUMES=1` because genesis records the switch — see `LIMITATIONS_AND_RECONCILIATION.md` and `SECURITY.md`).
- `make boundaries-stack` checks a running stack. The 18 December 2026 Act 1 measurement covered 25 probes with demo controls on and `hooks.disabled` with them off. It omitted the full hooks network check.
- `make test` runs the measured fast tier. On 20 December 2026 the previous selection passed all 1,953 tests in 394.16 seconds, exceeding the 60-second limit. That measurement predates the v5.6 checkout. See `tests/tiers.json` for the current selection and [test tiers](docs/design/TEST-TIERS.md) for the measurements and reruns.
- `make bench` measures the real primitives in `wwaa-poc/protocol-base:local`; it does not start the application stack.
- `make wp WP=P1` checks the crypto package in a read-only, network-less test container.
- `make wp WP=Y1` checks the independent verifier and its known-answer vectors.
- `make wp WP=MONEY` checks the money arithmetic and frozen golden numbers.
- `make wp WP=DOCS` checks this package's ownership, lint, and fixture tests.
- `make wp WP=<ID>` checks any other package in `OWNERS.json` (including `0B`, `0C`, `0D`, `0S`, `GATE`, `SPINE`, `SIGNER`, `CHAIN`, `WWAP`, `BOOT`, `LEDGER`, `NODE`, `CONSOLE`, `INSPECT`, `A1`, `A2`, `A3`, `A4`, `CTRL`, `FIX`, `RUNNER`, `ACC`, `PROBE`, and `TIER`).
- `make vectors-check` checks the vendored vector subset with the host-side standard-library tool.
- `make golden-check` regenerates and compares the money fixtures on the host.
- `make contracts-check` checks generated schema mirrors for drift.
- `make boundaries-static` runs the static boundary checks and planted canaries.
- `make strings-check` checks the exact scenario strings.
- `make docs-check` checks the living documents, pinned v5.6 source links and generated historical register on the host. This host-side command is separate from the DOCS container tests.

When started with `make up` or `make down VOLUMES=1 && make web`, `edge-proxy` publishes the node-connected stack on loopback (`127.0.0.1`): inspector on 8080, guest app on 8081, host app on 8082, Nomad on 8083, demo control on 8084, publisher on 8085, and owner console on 8088. Under `make web`, demo hooks are active with the per-run bearer token noted above. Each application and the demo control page also retain standalone sample-data modes for local unit tests.

## Walk Act 1 yourself

Start an isolated run with `make demo-web RUN_ID=walk`. Follow the five beats below by hand, including the lost acknowledgement, and run `make audit RUN_ID=walk` after the inspector check. The original `make act1` command also remains available on a fresh `make web` stack.

`make act1` drives 50 scripted steps through the same pages over HTTP. It measured 39 s on a freshly built stack and 142 s earlier the same day under heavy machine load (18 December 2026, 4-core Mac).

The following URLs use the default ports for the ordinary stack. For a managed demo, use the addresses printed at startup.

- Inspector: http://inspector.localhost:8080
- Guest: http://guest.localhost:8081
- Host: http://host.localhost:8082
- Demo control: http://control.localhost:8084
- Owner console: http://owner.localhost:8088

Button and link labels are the ones in `scenarios/narrative/act1.json`. Amounts come from the golden-number fixture (`tests/fixtures/contract/golden_numbers.json`) and from the node. The door code is static, not person-bound.

1. Mandates on the owner console. On the host Listings page, Alex submits "Request provider mandate". The owner console shows the card. The owner types the per-approval code the card displays, and the card shows APPROVED. Alex submits "Publish offer as unsigned draft". Sam opens "Me" and submits "Request mandate". The card shows DISCOVER, QUOTE_ACCEPT, PAY_HOLD, OBSERVE, a 600.000000 limit, expiry epoch 168, and "AI training denied". It is approved the same way and shows under Me as Limit 600.000000.

2. Search, quote and booking in the guest app. Search region "lakes" (field "Coarse region", button "Search this region") finds the listing, labelled "from host, unverified". "See the quote" waits on "Waiting for the host's quote". On the host, open "Stays" and submit "Issue quote with pinned terms". The quote shows Stay 400.000000, Refundable damage hold 100.000000, Carry buffer 0.402792 and Total to be locked 500.402792. "Accept quote" shows Decision ALLOW, Stage CONFIRMED. Then submit "Ask my agent to book": it shows Booked once, Signer calls 1. To see the lost acknowledgement instead, first submit "Drop next acknowledgement once" on demo control with Target node sam-node; "Ask my agent to book" then shows "Status unknown: checking, not retrying", and "Check the operation again" shows Booked once, Signer calls 1, with no second booking.

3. The gate's decision, then the door code. Host "Stays" shows "Booking paid (both holds, from ledger, verified)": 400.313278 and 100.089514 locked. Submit "Send through node sealed delivery". In the guest app, open "Trips", then "Open booking", then "Access code", then "Open sealed delivery". The door code is shown, labelled "static, not person-bound".

4. Checkout and release in the host app. On demo control, submit "To check-out (epoch 72) +72 h to Act check-out". In the guest app, open "Checkout" and submit "Check out". On the host, open "Stays" and submit "Draft observation co-signature". The stay hold settles: 400.000000 to Alex, demurrage 0.134292 to commons, carry 0.178986 returned to Sam, bond lien released 0.313418. On demo control, submit "+24 hours +24 h (24 h after check-out). Next: the host releases the refundable hold. Nothing is returned automatically before the 168 h limit." On the host, submit "Draft refundable-hold release": 100.044747 returned to Sam, demurrage 0.044767. Sam's receipt shows Net cost 400.179059, with the bill of materials naming the offer, quote and mandate.

5. The signed block in the inspector. "Inspect block" shows VERIFIED: three 7,856-byte slh-dsa-shake-128s votes, threshold 2. "Check an altered copy (one byte of the body changed)" shows FAIL, with the sentence "The altered copy does not match what the validators signed, so it is rejected." "Check a copy with one vote corrupted" shows "Still final: 2 of 3 valid votes meet the threshold of 2; ...".

## Measured primitive numbers

These are one development machine's results: Intel Core i5-8259U, portable C build of liboqs 0.17.0, five runs per operation. They are primitive timings, not story or stack timings. Reproduce them with `make bench`; the benchmark prints the machine, library version, operation sizes, and timing distribution.

| Operation | Median or observed range | Exact size |
|---|---:|---:|
| SLH-DSA-SHAKE-128s sign | about 1.35–1.42 s | signature 7,856 bytes |
| Three 128s signers at once, until two have signed | about 1.9–2.2 s | — |
| SLH-DSA-SHAKE-128f sign | about 60 ms | signature 17,088 bytes |
| 128s verification | about 1.3 ms | — |
| 128f verification | about 3.5 ms | — |
| FrodoKEM-640-SHAKE key generation, encapsulation, decapsulation | about 2 ms each | public key 9,616 bytes; ciphertext 9,752 bytes; shared secret 16 bytes |

On the running container stack, observed validator SLH-DSA-SHAKE-128s signing takes about 2.8 s idle and up to 6.5 s under load (each block requires two of three validator signatures). Scripted Act 1 (`make act1`) measured 39 s on a freshly built stack and 142 s under heavy machine load on 18 December 2026. These figures cover the first booking only. The sixty-second target applies separately to the fast tier and the narrative on a ready stack. It remains open (POC-DEC-27).

## Code planes and the one bridge

The domain-agnostic `protocol/` plane owns keys, canonical forms, envelopes, memory, and clearing arithmetic, along with the node, signer, cold-device, ledger, owner-console, and inspector services. Four server-rendered applications under `apps/` (`wwaaa_client`, `openstay_host`, `nomad_client`, and `turnover_oracle`) reach their owner's node only through its Local Agent API using `sdk/wwaa_app_sdk/` (while retaining in-memory sample-data ports for local unit runs). They do not import protocol code or perform key, digest, signature, or money operations. The story fixtures, scripted narrative, and demo control page live under `scenarios/`. See `ARCHITECTURE.md` for the control flow and custody model.

## How this project is built

Work packages are authored by several AI coding agents from written briefs, each in its own git worktree with a fixed file-ownership list. An orchestrating agent reviews each result and requires its containerised done-check before merging it. Milestone reviews and the checks themselves are part of the evidence; authorship by an agent is not a substitute for either.

## Licence and documents

Project code and documentation are Apache-2.0, copyright 2026 ryade76, publishing as The Higher Intelligence Agency; see `LICENSE` and `NOTICE`. The Apache licence includes its own patent licence (section 3) for this repository's code.

The WWAA specification is published separately as a [PDF and Markdown edition](https://github.com/worldwideagent/wwaa-spec/tree/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6).

- The text is under CC BY 4.0.
- The v5.6 edition also dedicates code boxes and their captions to the public domain under CC0 1.0.
- The publisher's [patent statement](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/PATENTS.md) describes a proposed, unsigned OWFa 1.0 commitment for v5.3. It records no signed commitment for v5.6.

Current comparisons cite the v5.6 edition. The historical decision register keeps its original page numbers. The names "WWAA" and "World Wide Agent Architecture" are covered by `TRADEMARKS.md`, not by any of these licences.

To contribute, see `CONTRIBUTING.md`. Every commit in a pull request must carry a Developer Certificate of Origin 1.1 sign-off.

Third-party material, not covered by the Apache-2.0 licence:

- htmx 2.0.11 (0BSD): `third_party/htmx/htmx.min.js` and its byte-identical copies in the `static/vendor/` folder of each application and of `scenarios/control/`, plus `protocol/wwaa_services/inspector/static/vendor/`; see `third_party/htmx/README.md`.
- A subset of the NIST ACVP-Server v1.1.0.42 FIPS 205 signature-verification vectors and published NIST SHAKE256 (FIPS 202) vectors in `protocol/schemas/vectors/`: US Government works, public domain in the United States (17 U.S.C. 105). Provenance and hashes are in `protocol/schemas/vectors/SOURCES.json`.
- Example cases from RFC 8785 (JSON Canonicalization Scheme, an Independent Submission RFC) in `protocol/schemas/vectors/jcs.v1.json`, marked per case and reproduced with attribution as short test inputs and expected outputs; see `NOTICE` for the RFC's copyright notice.

Project documents:

- `ARCHITECTURE.md`: planes, control flow, deployment, custody, ledger, memory, and money.
- `LIMITATIONS_AND_RECONCILIATION.md`: departures, weaknesses, and unmet requirements.
- [Security](SECURITY.md) maps the threat model to package tests and lists the remaining acceptance criteria.
- `docs/register/POC-DEC.md`: generated decision register; edit `docs/register/poc-dec.v1.json` instead.
- `docs/design/PLAN.md` and `docs/design/notes/`: planning records with dated authorship corrections.
- `docs/design/RULINGS.md` (binding conventions), `docs/design/CONTRACTS.md`, `docs/design/SERVICE-CONTRACTS.md` and the other files in `docs/design/`: maintained during the build.
- [Boundaries](BOUNDARIES.md) lists static checks and runtime probes.

Where any file in `docs/design/` speaks about authorship, affiliation, endorsement or the specification's licence, this README supersedes it.

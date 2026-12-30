# Discover a service and handle a withdrawal

OpenRide sees a driver who could arrive in seven minutes. A mirror still lists the driver, but the publisher has withdrawn the offer using a key the rider's client accepts only later. This example shows when the client should hide the estimate and when it can conclude the offer is gone.

The same search works for four kinds of service. The names and previews are local examples. The protocol carries a capability and a service endpoint.

| Example | Capability | Synthetic preview |
|---|---|---|
| OpenRide | `ride.estimate` | Seven minutes to pickup, two seats |
| OpenStay | `stay.availability` | Three nights for two guests |
| OpenMarket | `market.stock` | Four lamps in stock |
| OpenWork | `work.availability` | Six hours of illustration work |

For a purchase after discovery, follow the [WWAP setup](WWAP.md) and try the [four booking and recovery examples](actions/README.md). Use a known seller or add `--mesh` to check two temporary directories. The earlier preview below has its own setup.

For a caller in another language, try [a free echo in JavaScript](echo/README.md).
You can also [buy a reservation from JavaScript](actions/README.md#book-from-javascript)
and recover it after both the worker and the Python seller exit.
To start with an advertised service, [ask two directories](actions/README.md#book-from-a-directory-listing).
The JavaScript caller uses Node.js and public schemas and registries. The
Python SDK runs the directories and seller in the live exchange.

To receive a public listing while the publisher is offline, try the
[JavaScript mailbox reader](mail/README.md). It saves a verified answer
before confirming delivery and can repeat the confirmation after a restart.

## Run the examples

From the root of this repository, use Python 3.11 or later. The setup downloads the public SDK with Git and installs its canonical JSON dependency with pip. The example itself runs offline. Keep this checkout separate from the SDK used for the T17 payment race.

```sh
git clone https://github.com/worldwideagent/wwaa.git run/discovery-sdk
git -C run/discovery-sdk checkout --detach 4c53680da198605ed551058a50bc0040b1f25da3
python3 -m venv .venv/discovery
.venv/discovery/bin/python -m pip install rfc8785==0.1.4
PYTHONPATH="$PWD/run/discovery-sdk" .venv/discovery/bin/python tools/service_examples/offers.py OpenRide
PYTHONPATH="$PWD/run/discovery-sdk" .venv/discovery/bin/python tools/service_examples/offers.py
PYTHONPATH="$PWD/run/discovery-sdk" .venv/discovery/bin/python tools/service_examples/check_examples.py -v
```

## Implement the same behavior from the profile

Use the experimental [WWAP-SERVICE/0.1 offer and withdrawal rules](https://github.com/worldwideagent/wwaa-spec/blob/7853d9eb0fc54c8d904d60e377c6442301900428/docs/proposals/service-discovery/PROFILE.md#updates-and-withdrawal) and [search rules](https://github.com/worldwideagent/wwaa-spec/blob/7853d9eb0fc54c8d904d60e377c6442301900428/docs/proposals/service-discovery/PROFILE.md#3-automatic-search-and-safe-selection). Each example prints five states. The initial trial provides a local preview. The two waiting states give the reason `new_key`.

1. Read both approved manifests. Accept an observation-only offer at sequence 1. Refuse the withdrawal at sequence 2 because the second key is still unknown. The trial search shows a preview.
2. When the client accepts that key, mark the search incomplete (AMB-054). Hide the preview and report `wait`. Reading only the mirror still leaves the search incomplete.
3. Read both sources again. The withdrawal now authenticates for the same issuer, role, capability and audience. Report `no_match`. Replaying sequence 1 must leave the result unchanged.

The [SDK example](offers.py) uses in-memory tokens from [the public SDK](https://github.com/worldwideagent/wwaa/blob/4c53680da198605ed551058a50bc0040b1f25da3/SERVICES.md) to model the two keys. The tokens work only within this run. No endpoint is contacted. No ride, reservation, purchase, work order or payment occurs. The separate [OpenStay demo](../../README.md) exercises a booking.

## Recover a free estimate after a lost reply

The provider records a free ride estimate and exits before sending a single reply byte. In [recover.py](recover.py) a fresh client asks a restarted provider about the **original acceptance**. The rider receives the signed result of seven minutes and two seats. Another provider process receives a delayed copy of the original acceptance. It returns the same signed records. One preview and one decision remain on disk.

Use the discovery setup above and add the [WWAP Core draft](https://github.com/worldwideagent/wwaa-spec/blob/41b1b969663982a1ff781829cc5c720076dab55d/standard/core.md). Only the Git setup requires a connection.

```sh
git clone --branch draft/wwap-standard https://github.com/worldwideagent/wwaa-spec.git run/preview-spec
git -C run/preview-spec checkout --detach 41b1b969663982a1ff781829cc5c720076dab55d
export PYTHONPATH="$PWD/run/discovery-sdk:$PWD/run/preview-spec/standard/tools"
.venv/discovery/bin/python tools/service_examples/recover.py OpenRide
.venv/discovery/bin/python tools/service_examples/check_recovery.py -v
```

For a different preview, replace `OpenRide` with `OpenStay`, `OpenMarket` or `OpenWork`. The checks run all four, reject altered content and mismatched operations, and stop before sending a request when discovery is incomplete or the offer was withdrawn.

### Follow one operation

1. The SDK finds a free observing trial. Local configuration maps its capability to a Core service and a test identity. The parties check a signed request and quote. The price and spending limit are zero and the rail is `none` (WIR-028 to WIR-031).
2. The caller saves the complete Accept frame before sending it (WIR-032). The provider verifies the signature and checks the provider identity, caller identity and operation key. It runs the draft’s acceptance, storage and completion rules inside one SQLite transaction (WIR-033 to WIR-035). The transaction saves the signed reply body and appends one local effect, the preview bytes. The provider exits abruptly just after commit. The caller still treats the outcome as unknown.
3. A fresh client reads the saved frame and signs a Lookup with the acceptance digest, original operation key and a new nonce (WIR-037 and WIR-038). A new provider process checks the signature and records the nonce. It returns the stored result. The client verifies the operation, answer and content (WIR-050).
4. A third provider process receives the same Accept bytes. A matching scope and acceptance digest return the original decision. Reusing the key for a different acceptance or the quote for another key raises `OPERATION_KEY_CONFLICT`. The parent process compares both reply bodies and counts the effects and decisions on disk.

### What survives a restart

[preview_store.py](preview_store.py) provisions a fresh directory once per example. Only `book.db` belongs to the simulated backup. Each change updates a number and digest there and in a separate `note.db` in one transaction using SQLite’s rollback journals. Startup opens both files in read/write mode without creating them. An unavailable file gives `BUSY`. If the history and note disagree, Lookup gives `BUSY` and the old quote is expired (WIR-053). Neither path recalculates the preview.

The [storage tests](check_recovery.py) use short inputs after the signature-check boundary. They race two deliveries, repeat a lookup nonce, change scopes, inject a database failure between effect and decision, remove each file and restore an earlier copy of the book. The four full examples use signed frames.

### Replace the seller

On Linux or macOS, use the same environment to run [witness.py](witness.py).
Omit the name for all four previews.

```sh
.venv/discovery/bin/python tools/service_examples/witness.py OpenRide
```

The buyer sends the same signed frames as above. Each seller starts in an empty
directory and communicates with the decision store through two private pipes.
The store asks for a signed result only when it has no decision. It commits the
preview and that exact result together. Only then does the seller get confirmation.
The first seller exits before replying and its working directory is removed.

A replacement receives the buyer's lookup. A third process receives the delayed
acceptance. Both must return the same signed decision. For OpenRide expect
`unknown`, then `ready`, with one operation and one committed preview. The checks
also interrupt the seller before commit. That leaves no preview, and a missing
store stops work with `BUSY`.

The pipes are a private application interface between trusted processes. The
store keeps a transaction open while this small synchronous example signs a
result. It has no public endpoint. Use synthetic inputs only.

### Limits

The SDK handles discovery. The pinned Core reference supplies signing, verification, frames and the first acceptance decision. The example stores the completed decision and implements lookup and replay for one free quote over a fixed 20-second interval. It keeps question nonces throughout that short run. It uses synthetic data and public test keys. Never use these keys elsewhere.

The guarantee covers one committed local preview. A failed transaction may require a new calculation. An external booking or payment needs its own recovery mechanism. In the pipe example the seller can be replaced because the store survives. The database and its note are on one machine. Losing or rolling back both together can defeat the check. Both files disappear at the end of the demo. It does not demonstrate recovery after loss of the storage machine.

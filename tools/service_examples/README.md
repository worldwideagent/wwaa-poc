# Discover a service and handle a withdrawal

OpenRide sees a driver who could arrive in seven minutes. A mirror still lists the driver, but the publisher has withdrawn the offer using a key the rider's client accepts only later. This example shows when the client should hide the estimate and when it can conclude the offer is gone.

The same search works for four kinds of service. The names and previews are local examples. The protocol carries a capability and a service endpoint.

| Example | Capability | Synthetic preview |
|---|---|---|
| OpenRide | `ride.estimate` | Seven minutes to pickup, two seats |
| OpenStay | `stay.availability` | Three nights for two guests |
| OpenMarket | `market.stock` | Four lamps in stock |
| OpenWork | `work.availability` | Six hours of illustration work |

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

The rider sees a free trial, accepts a quote for an estimate and loses the reply. Asking for the estimate again could repeat the work. In [recover.py](recover.py) a fresh client process asks what happened to the **original acceptance**. The provider returns seven minutes and two seats. A delayed copy of the same acceptance then arrives. The provider still has one operation and ran one calculation.

Use the discovery setup above and add the [WWAP Core draft](https://github.com/worldwideagent/wwaa-spec/blob/41b1b969663982a1ff781829cc5c720076dab55d/standard/core.md). Only the Git setup requires a connection.

```sh
git clone --branch draft/wwap-standard https://github.com/worldwideagent/wwaa-spec.git run/preview-spec
git -C run/preview-spec checkout --detach 41b1b969663982a1ff781829cc5c720076dab55d
export PYTHONPATH="$PWD/run/discovery-sdk:$PWD/run/preview-spec/standard/tools"
.venv/discovery/bin/python tools/service_examples/recover.py OpenRide
.venv/discovery/bin/python tools/service_examples/check_recovery.py -v
```

For a different preview, replace `OpenRide` with `OpenStay`, `OpenMarket` or `OpenWork`. The checks run all four and reject altered content and a result for a different operation. They also feed the SDK’s incomplete and withdrawn search results to the client and confirm it stops before sending a request.

### Follow one operation

1. The SDK finds a free observing trial. Local configuration maps its capability to a Core service and a test identity. The parties check a signed request and quote. The price and spending limit are zero and the rail is `none` (WIR-028 to WIR-031).
2. Before sending, the caller writes the complete Accept frame, including the operation key and spending limit, to a temporary file (WIR-032). The draft reference provider accepts, stores the answer and reports `ready` (WIR-033 to WIR-035). Only the provider retains the result. The caller's outcome is still unknown.
3. A new Python process reads the saved frame on standard input. It checks the acceptance and signs a Lookup with its digest, original operation key and a fresh nonce (WIR-037 and WIR-038). The provider checks the signature before lookup. The caller checks that the ready operation names the answer and verifies the content against that answer (WIR-050).
4. Deliver the exact acceptance a second time to test duplicate delivery. A repeat must leave the calculation count at one. An unresolved lookup stops the example.

### Limits

The SDK handles discovery. The pinned draft's Python reference handles Core records, decisions and frames. The two peers already know their test identities and service settings. The code uses public test keys from the draft's vector generator, a fixed clock and synthetic data. Never use these keys elsewhere. Signing can take several seconds.

The provider runs in memory on one machine. Only the client lookup starts in a new process. The temporary file disappears after the run and has no off-host backup. The example tests a lost reply with a surviving provider, without simultaneous callers, external work, real bookings or payments. It makes no interoperability or production claim.

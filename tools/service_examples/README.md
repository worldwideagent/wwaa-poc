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

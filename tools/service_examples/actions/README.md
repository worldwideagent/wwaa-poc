# Recover a booking after the worker exits

A buyer sees no reply. The seller has a pending operation and the inventory worker has already reserved the last item. Can they determine what happened without selling or charging twice?

Run any of these examples offline after setup. All identities, goods, dates, work and amounts are synthetic. Each run starts with fresh databases and a buyer budget of 20.00 test credits.

| Example | Local business rule | End of the example | Net test credits |
| --- | --- | --- | ---: |
| OpenRide | Reserve a driver for two seats | Finish the ride and free the driver | 3.25 |
| OpenStay | Reserve all three nights together | Cancel and release the nights | 0.00 |
| OpenMarket | Reserve the last lamp | Ship, return and restock it | 0.00 |
| OpenWork | Commission one illustration | Approve the submitted work by digest | 6.00 |
| OpenWork with `--dispute` | Dispute the submission | The seller grants a full refund | 0.00 |

## Run

From the proof-of-concept repository root use Python 3.11 or later with SQLite 3.37 or later. Use a separate environment for this draft. The [preview and discovery examples](../README.md) use an earlier SDK.

```sh
git clone https://github.com/worldwideagent/wwaa.git run/wwap-sdk
git -C run/wwap-sdk checkout --detach c32219e7fe47b4a01c2df2a2df68600e3d8d5561
python3 -m venv .venv/wwap
.venv/wwap/bin/python -m pip install ./run/wwap-sdk/wwaa
.venv/wwap/bin/python -I run/wwap-sdk/scripts/check_installed_draft.py
.venv/wwap/bin/python -B tools/service_examples/actions/example.py OpenRide
.venv/wwap/bin/python -B tools/service_examples/actions/example.py
.venv/wwap/bin/python -B tools/service_examples/actions/example.py OpenWork --dispute
.venv/wwap/bin/python -B tools/service_examples/actions/check_actions.py -v
```

Omit the app name for all four ordinary paths. Each result should show one booking, an initial `unknown` outcome, recovery by `lookup` and the net amount above. The pure Python signature implementation can take a few minutes.

## Where each decision lives

1. [The seller](example.py) quotes one service for 60 seconds. The quote is subject to availability. Two customers can hold quotes on a single lamp. The winner is the one whose reservation commits first.
2. [The worker](book.py) commits the reservation, inventory and exact answer in one SQLite transaction, then exits with code 73 before replying. It knows no wire format. The seller supplies the provider, authenticated caller and operation key. The application checks that a replay also agrees on the service and request.
3. The SDK's local transport simulates a provider outage. Both agents reopen their stores. An interrupted action is still unknown and the buyer has spent zero. The seller reads the worker's decision and delivers that answer. An absent decision leaves the operation pending because a worker could still finish. The buyer looks up the original operation twice. The two replies agree and there is one sale.
4. [The catalog](catalog.py) determines the next allowed step. The buyer sends signed management and status requests. The seller performs fulfillment locally. For refunds the worker records that a full refund is due. The seller uses the original sale and repeats the cumulative refund after losing the local confirmation. The buyer refreshes the payment, then reads the result with the seller offline.

See the [Core rules for quoting, recovery and payment](https://github.com/worldwideagent/wwaa-spec/blob/35eafeb65f9a738b91cd5d45cb1e519433da31ea/standard/core.md). No booking fields or inventory rules are added to Core. Each example supplies its seller directly. It does not connect to a public mesh, settle real funds, arbitrate disputes or prove delivery of a physical good.

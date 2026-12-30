# Recover a booking after the worker exits

A buyer sees no reply. The seller has a pending operation and the inventory worker has already reserved the last item. Can they determine what happened without selling or charging twice?

Run any of these examples offline after setup. All identities, goods, dates, work and amounts are synthetic. Each run starts with fresh databases and a buyer budget of 20.00 test credits.

| Example | Local business rule | End of the example | Net test credits |
| --- | --- | --- | ---: |
| OpenRide | Reserve a driver for two seats | Finish the ride and free the driver | 3.25 |
| OpenStay | Reserve all three nights together | Cancel and release the nights | 0.00 |
| OpenStay with `--complete-stay` | Use the three nights | Check out and return the deposit | 4.00 |
| OpenMarket | Reserve the last lamp | Ship, return and restock it | 0.00 |
| OpenWork | Commission one illustration | Approve the submitted work by digest | 6.00 |
| OpenWork with `--dispute` | Dispute the submission | The seller grants a full refund | 0.00 |

## Run

Install the [Python SDK](../WWAP.md#python-sdk) once, then run these commands from the proof-of-concept repository root.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/example.py OpenRide
.venv/wwap/bin/python -B tools/service_examples/actions/example.py OpenStay --complete-stay
.venv/wwap/bin/python -B tools/service_examples/actions/example.py
.venv/wwap/bin/python -B tools/service_examples/actions/example.py OpenWork --dispute
.venv/wwap/bin/python -B tools/service_examples/actions/check_actions.py -v
```

Omit the app name for all four ordinary paths. Each result should show one booking, an initial `unknown` outcome, recovery by `lookup` and the net amount above. The pure Python signature implementation can take a few minutes.

## Return a stay deposit

OpenStay charges 5.00 test credits, including a 1.00 deposit. The buyer
agrees to `deposit_units: 100` in the reservation request. A customer can
cancel before check-in for a full refund. Only the host can check a guest
in and out. Checkout keeps the nights used.

The host reads the deposit from the original decision, even if the offer
has changed. Both attempts to return it ask for a cumulative 1.00 on the
same purchase. A restart between attempts leaves one booking and a net
charge of 4.00. The buyer has 16.00 left. These are application rules.
The signed payment uses the same refund operation as cancellation.

## Book from JavaScript

The [buyer](buyer.mjs) uses Node.js built-ins and reads two public files
from the standard, the Core schema and the frame operation registry.
The [test driver](check_buyer.py) starts a Python seller with the SDK
installed above. It supplies a trusted invitation and a local order.
The JavaScript process makes its own purchase and checks the signed reply.

These checks ran on Node.js 26.3.0 with the key types listed in the
[Core caller guide](../echo/README.md). Set `WWAP_STANDARD` using the
[public draft](../WWAP.md#public-draft), then run these commands from
the repository root. The first command needs only Node.js and the draft.

```sh
node --test tools/service_examples/actions/check_buyer.mjs
.venv/wwap/bin/python -B tools/service_examples/actions/check_buyer.py -v
```

To follow one ride, add `Booking.test_ride` to the last command.
The same test runs for OpenStay, OpenMarket and OpenWork. Each order has
its own directory. Its maximum is an integer in hundredths of a test credit.
The seller may still decline if capacity runs out. The buyer explicitly
allows that condition with `allowConditional` and checks the signed quote
for `subject-to-availability/1`. A quote alone never confirms a booking.

1. A limit one unit below the price stops the purchase before acceptance.
2. At the approved price the buyer saves the signed acceptance. The worker
   commits the reservation, then the worker and the seller both exit.
3. A fresh process refuses changes to the price limit, request, service or
   seller. With the original order it recovers by lookup over HTTPS.
4. The buyer checks the receipt, booking reference, initial state and exact
   request details. The driver compares the operation and booking with the
   seller's records. A final process checks the saved result offline.

The driver also runs two buyers for the last place in each app. It lets
both buyers send their acceptances before the seller decides either one.
The first decision takes the place. The seller signs a refusal for the
other buyer and exits before either reply arrives. Each buyer uses its own
saved acceptance to look up its decision and checks it again offline.

Expect one reservation, one charge and one refusal in each two-buyer run.
The buyer recognizes a refusal for lack of capacity only when the seller
is also the record keeper. Its signed operation must name this caller,
operation key and acceptance. Silence or a pending decision leaves the
purchase unresolved. A failed operation can involve a charge and is
outside this example.

Use temporary test directories only. A pending purchase includes a local
test key and has no backup.

## Book from a directory listing

Try OpenRide, OpenStay, OpenMarket and OpenWork with the setup above.
The [JavaScript reader](directory.mjs) uses one more public file, the
Mesh schema. It shares the [pinned HTTPS connection and reply checks](../mesh.mjs)
with the [mailbox example](../mail/README.md).

```sh
node --test tools/service_examples/actions/check_directory.mjs
.venv/wwap/bin/python -B tools/service_examples/actions/check_discovery.py -v
```

1. The driver gives the buyer two trusted directory identities, their
   loopback addresses and pins, and the seller and service to look for.
   JavaScript asks both directories directly. It checks each directory's
   signature on the reply and the seller's on the listing. The
   [Python readers](discovery.py) must independently choose the same
   listing. The buyer takes `provider`, `service` and `manifest` from
   the open action and supplies its own request and limit.
2. The seller changes address. The JavaScript buyer checks the new signed
   manifest against the old listing and stops before asking for a quote.
   With a new listing it can book. The worker and seller exit before the
   buyer gets its reply.
3. The seller reconciles the reservation and withdraws the listing.
   Both readers check while one directory still shows the old offer,
   then again when both have the change. The withdrawal wins both
   times. The original reservation still stands.
4. The buyer keeps the original manifest digest with its saved purchase.
   Replacing or removing it stops recovery before any network call. With
   the original order, the buyer makes one lookup, verifies the receipt and
   checks it again offline.
5. Both directories shut down. The seller reopens with only the services
   for existing orders. The same buyer follows the ride to completion,
   cancels or completes the stay, returns the shipped lamp or disputes
   the work. A lost status reply is still recoverable after the state changes.
   A new question gets the later state.
6. For each refund, the signed payment shows the return while
   the seller's own record still says `due`. The seller reconciles it.
   With everyone offline, the buyer checks each saved answer and the
   final balance. The original order and withdrawal mark stay intact.

To follow the deposit alone, add `Discovery.test_stay_deposit` to the
Python command above. Check for a single charge of 500 units and a
return of 100 on that purchase, even after both directories close.

Each directory also signs a listing it calls `policy`. The Python
reader asks for listings at that directory's identity key and checks
the issuer, listing name and summary. The name is a local choice. An
empty response would leave the policy unknown.

The example expects one listing on a dedicated topic, two distinct
directories and one initial key per identity. It uses one private folder
per order. The file `listing-mark` remembers the highest verified revision.
Older replies cannot reopen a withdrawal. Two conflicting listings at the
same revision block a new order until a higher revision arrives.

When a directory replies `BUSY` with a delay of up to ten seconds, the
reader waits that long and makes a fresh question. It retries at most
twice per directory. This applies only to finding the offer. It never
repeats a purchase.

These are local choices. A direct invitation can omit `manifest`. A
directory cannot promise that stock is still available.

## Check a later payment

Run the [OpenStay adjustment test](check_buyer.py) with the setup above.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_buyer.py -v Adjustments
```

The booking costs 500 units. The seller first returns 125 and then
returns the rest. The JavaScript buyer gets the new signed receipts by
lookup. It shows 500 charged throughout, with net payments of 500, 375
and finally 0. Asking again changes nothing. The three nights stay
reserved. Cancellation is a separate action.

Ordinary reads recheck the saved replies offline. Passing `refresh` to
[the buyer](buyer.mjs) after its directory and port requires a completed
purchase and can only ask about that purchase. The original acceptance
and reply stay on disk. Each new decision gets its own file. The buyer
checks both revisions, the link to the previous receipt when present,
and the amounts across any gap. A conflicting signed correction stops
this example and leaves both records for review.

## Ask what happened to a booking

Run the [status tests](check_status.py) after the JavaScript setup above.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_status.py -v
```

With a saved reservation, run `node buyer.mjs DIR PORT status 1` from
this directory. The number names an observation in the buyer's folder.
Use one to nine decimal digits with no leading zero. The number stays
local. Reuse it to recover a lost reply or check a saved answer offline
with port `0`. Choose a new number to ask the seller again. Each new
observation is a free request signed by the original buyer.

In the tests the seller answers, exits before sending the reply and
changes the booking on restart. Retrying `status 1` recovers the first
answer. Asking for `status 2` shows a ride in progress, a cancelled or
occupied stay, a shipped lamp or a submitted illustration. OpenWork compares the
reported digest with the submitted bytes before disputing the work.

The seller may still report a refund as `due` after returning the deposit
or the full price if it lost the local confirmation. Use `refresh` on the original
payment to check the amount returned. A later observation shows
`confirmed` once the seller records the confirmation. Each saved
observation keeps its original answer.

## Recover a customer decision

Run the [decision tests](check_decision.py) with the setup above.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_decision.py -v
```

The same buyer now asks for a change to the booking. The seller records
the decision and exits before sending its reply. After restart, neither
service needs to be listed. The buyer looks up the free decision and
checks the payment on the original purchase separately.

| App | Customer asks to | What the seller does | Net test credits |
| --- | --- | --- | ---: |
| OpenRide | Cancel | Release the driver | 0.00 |
| OpenStay | Cancel | Release all three nights | 0.00 |
| OpenMarket | Return a shipped lamp | Restock the lamp | 0.00 |
| OpenWork | Approve the submitted work | Keep the commission | 6.00 |
| OpenWork | Dispute the submission | Grant a refund after the dispute | 0.00 |

The test driver writes `choice.json` beside the original order and passes
`manage` to the JavaScript buyer. A choice names the saved `booking`
and a customer `action`.

For OpenWork, the customer saves the file they reviewed as `submission`
beside `choice.json`. Before approving or disputing the work, the buyer
compares the file's SHA-256 digest in lowercase hexadecimal with `proof`
in the choice. A difference of one byte stops the decision. Only the
digest goes to the seller, who checks it against the submitted work
and checks who owns the booking. The file can be offline when the
buyer looks up a lost reply.

This example permits one customer decision per purchase. It uses a new
operation key, the same buyer key, and a price of zero. Its files go in
`decision/` without another copy of the private key. Retrying with a
different choice fails. Repeating the same choice reads the saved reply
or asks about the pending decision. A dispute can be recorded before
the seller agrees to a refund. Only a later receipt shows the return.

## Give one buyer a limit across four sellers

Run [the shared budget example](shared.py) with a single buyer, four
sellers, one independent record keeper and 11.65 test credits. The SDK's
local transport keeps the parties in one process. Each seller has its own
inventory database. The buyer uses `ask` under a standing limit. Calling
`accept` would give the owner's explicit approval for that purchase.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/shared.py
.venv/wwap/bin/python -B tools/service_examples/actions/shared.py --dispute
```

| What the buyer knows | Available test credits |
| --- | ---: |
| Ride, stay and lamp reserved with all three replies lost, then buyer restarted | 1.00 |
| Three lookups confirm those charges | 1.00 |
| Keeper refunds the stay, seller restarts before recording confirmation | 1.00 |
| Seller confirms the refund, buyer loses the lookup reply and restarts | 1.00 |
| Buyer refreshes the payment and sees the refund | 6.00 |
| One job booked for exactly the available amount | 0.00 |
| Ride completed, lamp returned and work approved | 2.40 |
| Same run with a dispute and a full refund for the job | 8.40 |

After reopening its database the stay seller finds one refund due. It
retries the same return. The keeper still has 6.00 available for the buyer.
The buyer reopens its own store after a lost lookup reply and still sees
the original charge. Only the next lookup changes the buyer's balance.

Both attempts to book the job before the successful refresh require approval. No job
acceptance reaches the seller until the buyer has the new receipt. This
spending policy belongs to the buyer. The apps decide which reservations
to cancel or refund.

## Lose the seller's working folder

Run [the replacement example](replacement.py) for one app or all four.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/replacement.py OpenMarket
.venv/wwap/bin/python -B tools/service_examples/actions/replacement.py
```

The inventory worker commits the last item and exits. A separate record
keeper holds the buyer's test credits. The original seller's folder is
removed before a replacement starts with new working keys.

The owner exported the seller's keys before this purchase. Three other
records survive in separate stores. The quote history proves which offer
was checked before the key change. The record keeper identifies the
accepted operation and its receipt. The inventory database says whether
that exact reservation committed. Only then can the replacement deliver.

The buyer asks twice after restarting. Expect one lookup, one booking
and one charge. For the lamp, the buyer keeps 17.60 test credits and
the seller receives 2.40. These runs stop before fulfillment or refunds.
They use a local simulated network and separate folders on one machine.
The test suite also withholds the history and drops a keeper reply.
Each interruption must leave the seller waiting.

## Lose the keeper’s reply after payment

Run the same interruption for OpenRide, OpenStay, OpenMarket and OpenWork.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_actions.py -v LostReceipt
```

The seller reserves the item. The keeper transfers the test credits, but
the seller misses the reply. After a restart only the buyer can reach the
keeper. The buyer calls `recover(wait=0)` to show the seller the signed
receipt. Even if that reply also gets lost, the buyer can look up the
original booking by its operation key. Use `refresh_payment()` when you
only want to check payment.

The check compares the result with the inventory decision saved before
the restart. It also checks the keeper’s balances, the buyer’s budget,
and that a second recovery leaves just one acceptance and one reservation.

## Recover four purchases on a new computer

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_actions.py -v LostBuyer
```

One buyer starts with 20.00 test credits. A ride costs 3.25, a stay 5.00,
a lamp 2.40 and a job 6.00. The last seller's reply goes missing. The
original buyer shuts down and stays offline.

The replacement starts with an empty store, an earlier key export and
the owner's log. In this local example the latter two live in separate
paths outside the buyer's folder. For a real move the owner would need
them to survive loss of that computer (Core, WIR-032 and WIR-055).

While the keeper is unreachable a new order raises `RecoverFirst`. Once
the keeper answers, the buyer can read all four original results by
operation key. The test compares each result with the seller's inventory
and checks that 3.35 remains available with nothing on hold. Repeating
an order still raises `StillOpen` because the original question was lost.
The owner can inspect the old purchase before deciding whether to buy
again. The new computer sends zero acceptances.

### Reach the two keepers at different times

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/reconnect.py --first east
.venv/wwap/bin/python -B tools/service_examples/actions/reconnect.py --first west
```

This time each keeper starts with 10.00 test credits for the buyer.
The replacement can reach only one keeper and its two sellers. It then
closes, reopens its store and can reach only the other side.

| First side reached | Orders confirmed before restart | Spent | Still reserved |
| --- | --- | ---: | ---: |
| East | OpenRide and OpenStay | 8.25 | 8.40 |
| West | OpenMarket and OpenWork | 8.40 | 8.25 |

The buyer keeps the first set of answers and refuses new orders while
waiting for the second. Once the missing partners answer, the example
compares all four results with inventory and checks each seller's balance.
The buyer has 1.75 at the eastern keeper and 1.60 at the western keeper,
with 3.35 available and nothing held across the two accounts.

Add `--cancel` to either command to cancel the stay on the east side or
the lamp order on the west side before losing the original buyer. The
seller releases the room or lamp immediately. It returns the payment
after the replacement has closed and the first side is out of reach.

The buyer still has 3.35 available when the second side answers. Only
the first keeper comes back. Its first reply is lost. The next lookup
brings a new receipt for the original booking. A further lookup leaves
the same amount available.

| Cancellation | East | West | Available after receipt |
| --- | ---: | ---: | ---: |
| OpenStay | 6.75 | 1.60 | 8.35 |
| OpenMarket | 1.75 | 4.00 | 5.75 |

## Lose the HTTPS connection after the reservation

Run the reservation step alone with a real HTTPS listener on loopback.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/live.py OpenRide
.venv/wwap/bin/python -B tools/service_examples/actions/live.py
```

The [driver](live.py) starts the seller in a child process. The inventory
worker commits the last item and exits. The seller then exits without
answering the buyer. The buyer closes its own store with zero spent.

On restart the seller finds the one reservation for this buyer and operation.
It uses that decision to deliver the answer. The buyer reopens its store and
asks twice. Only one `lookup` should cross the network. The second request
uses the saved answer. A successful run checks that the seller charged once,
the buyer has the matching balance and inventory shows one reservation.

All four examples stop before cancellation, returns or fulfillment. Expect
3.25, 5.00, 2.40 and 6.00 test credits for OpenRide, OpenStay, OpenMarket and
OpenWork respectively. Each run uses separate temporary stores. The driver
supplies the current test certificate and checks the same seller identity
and address after restart. This assumes the stores survived the interruption.

## Replace the HTTPS seller with an empty one

Run [the replacement over HTTPS](relocate.py) for one example or all four.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/relocate.py OpenMarket
.venv/wwap/bin/python -B tools/service_examples/actions/relocate.py
```

The worker commits and exits before replying. The original seller process
exits too. The driver discards its whole working folder. The buyer's money
is still on hold. A new seller uses the owner's earlier key export and
verified quote history. It asks the separate record keeper for open sales.
Only a lookup of the original inventory decision can complete this one.
An absent decision or an unreachable worker leaves the sale unresolved.

The buyer reopens its store and asks twice. Check for one reservation,
one lookup at the seller and the same receipt at both ends. The keeper
must have released the entire hold and paid the seller exactly once.

To continue after that lookup, run the same customer and provider steps
as in the table above. The second command disputes the OpenWork submission
and returns the payment.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/relocate.py --finish
.venv/wwap/bin/python -B tools/service_examples/actions/relocate.py OpenWork --dispute
```

The first balances show the purchase. The `outcome` field shows the final
states, refund status and balances. Each customer action is sent twice.
When the app owes a refund, it loses the local confirmation and requests
the same cumulative amount again. Compare the final signed receipt at both
ends with the keeper's balances.

After losing its records, the seller needs a fresh answer from the buyer's
owner before it can accept a new delegated action, even one with no price
(WIR-021). Here the test driver asks the owner's key store directly, with
a new nonce. This handoff is local. Across machines, use an authenticated
channel to that owner. A matching nonce alone cannot establish who answered.
The original reservation callback still permits only the one lookup.
The app supplies its normal management and status services separately.

This command runs on one computer with private test certificates. To
separate the roles, give the buyer, keeper and inventory worker their
own stores. Start the replacement at the original seller's address with
a fresh working folder. Only the owner export and quote history move
between sellers. The `inventory` callback belongs to the application.
Give the replacement read access to the decision by seller, buyer and
operation key, and check the service and exact request before returning it.
Keep the business database off the seller's machine.

## Two buyers want the last unit

Run [the two buyers](contend.py) against one seller on loopback HTTPS.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/contend.py OpenMarket
.venv/wwap/bin/python -B tools/service_examples/actions/contend.py
```

Both buyers see a price before either can accept. Each quote explicitly
says `subject-to-availability/1`. A binding quote without that condition
would require the seller to hold the unit before signing it.

The two buyers send their acceptances together. The test transport drops
both replies before the buyers process them. Each buyer has set aside the
price. All three agents close and reopen their stores.

Each buyer calls `recover()` once, then reads the local decision twice.
There is one lookup per buyer. The winner receives the exact booking
stored by the inventory worker. The other buyer has the full budget back.
For the lamp the two charges are 2.40 and 0.00 test credits in either order.
The losing request can be refused before it reaches the worker or fail
when the worker finds that the other reservation already committed.

## Find the seller and then lose its listing

The default run supplies the seller directly. With `--mesh`, each run also
opens two temporary HTTPS listeners on 127.0.0.1. Nothing joins a public mesh.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/example.py --mesh
.venv/wwap/bin/python -B tools/service_examples/actions/example.py --mesh OpenWork --dispute
```

1. The seller puts its signed listing and evidence into a [Mesh pack](https://github.com/worldwideagent/wwaa-spec/blob/d0cefdcd954df74105d87abae83cc7f30f6ce7dd/standard/mesh.md) (MSH-049). Two directories import the pack. Each reader knows only its own directory.
2. [The buyer's discovery policy](discovery.py) requires both searches to finish for the same issuer and listing ID. A name the reader could not retrieve might be a newer withdrawal. Even when both readers show the same offer, the buyer waits if either reports an incomplete search. A higher revision wins. A missing, contradictory, withdrawn or ambiguous offer cannot start a purchase. Both directories run on one host in one address group. They cannot guarantee a fresh result.
3. A local address book maps the issuer to a test address. The buyer checks the signed manifest's issuer and digest and looks for the advertised action before asking for a quote. Only directory traffic travels over HTTPS. Core uses the SDK's local transport throughout.
4. After the worker commits and the buyer loses the reply, the seller withdraws the listing. One directory still holds the older offer. The newer withdrawal wins. Both then keep the withdrawal, and replaying the original pack cannot revive the offer.
5. With the offer gone, the buyer still has a signed operation. It recovers by lookup without ordering again. Expect `directories` equal to 2 and `withdrawn_before_lookup` equal to true, with the same booking and net cost as before.

## Reopen a slot without repeating an old order

Run the reopening tests with the same environment.

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/check_actions.py -v Reopening
```

In each app, both readers have an earlier offer on disk. They learn of the
withdrawal through HTTPS and restart with both directories offline.
They still show the withdrawal. The buyer can recover the original booking
and its contents, but a new booking needs two fresh searches. Check that
there was only one acceptance and one reservation.

A completed ride, cancelled stay, returned lamp or refunded work dispute
releases capacity. The old listing remains withdrawn until the seller
publishes a higher revision. One directory receives it while the other
still shows the withdrawal.

Each app tries two buyers in separate runs. A different customer can now
reserve the slot. A returning customer can also deliberately book again.
How can the app distinguish a second decision from a retry of the first?

The buyer saves each decision in a separate file before asking for a quote.
The file holds the buyer, verified provider, service, request, maximum
price in hundredths of a test credit and a fresh SDK tag. Keep these files
in the buyer's private storage. Only the buyer reads them.

```python
# Once, after the customer chooses another booking.
save_order(path, buyer, provider, offer)
result = place_order(path, buyer)

# After a lost reply, reopen the same buyer store and reuse the file.
result = place_order(path, buyer)
```

[`save_order`](example.py) refuses to replace a decision. A missing file
or the wrong buyer stops the retry. OpenRide loses the quote reply and
reopens the order after 60 seconds. The buyer checks the replacement
quote against the saved price. A higher fare needs approval even when
the buyer has a larger budget. At the agreed fare there is one booking.
The file alone cannot recover a lost wallet. See [recovery on another
computer](#recover-four-purchases-on-a-new-computer) for that case.

In each returning customer test, the second reply disappears. Expect
one acceptance and one lookup for that order. Opening the first file
again returns its original booking and net charge, including any refund.
The seller has exactly two bookings.

OpenMarket also loses confirmation of a refund. The seller restocks
the returned lamp and sells it again. Repeating the first return and
checking its refund leaves the second buyer's lamp reserved. The first
buyer paid zero after the refund and the second paid 2.40 test credits.

## Where each decision lives

1. [The seller](example.py) quotes one service for 60 seconds. The quote is subject to availability. Two customers can hold quotes on a single lamp. The winner is the one whose reservation commits first.
2. [The worker](book.py) commits the reservation, inventory and exact answer in one SQLite transaction, then exits with code 73 before replying. It knows no wire format. The seller supplies the provider, authenticated caller and operation key. The application checks that a replay also agrees on the service and request.
3. The SDK's local transport simulates a provider outage. Both agents reopen their stores. An interrupted action is still unknown and the buyer has spent zero. The seller reads the worker's decision and delivers that answer. An absent decision leaves the operation pending because a worker could still finish. The buyer looks up the original operation twice. The two replies agree and there is one sale.
4. [The catalog](catalog.py) determines the next allowed step. The buyer sends signed management and status requests. The seller performs fulfillment locally. The worker records when a refund is due. The seller uses the original sale and repeats the cumulative refund after losing the local confirmation. The buyer refreshes the payment, then reads the result with the seller offline.

See the [Core rules for quoting, recovery and payment](https://github.com/worldwideagent/wwaa-spec/blob/d0cefdcd954df74105d87abae83cc7f30f6ce7dd/standard/core.md). No booking fields or inventory rules are added to Core. No example settles real funds, arbitrates a dispute or proves delivery of a physical good.

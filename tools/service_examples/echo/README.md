# Build a caller from Core

The JavaScript caller asks for a text echo over HTTPS or a TLS stream.
It runs for free by default. A separate test opts into a maximum of
0.40 synthetic credits for one echo. A
Python seller can disappear after it executes the request, before the
answer reaches the caller. The caller reopens its files and asks what
happened, even when the seller has stopped offering echoes.

The [reservation buyer](../actions/README.md#book-from-javascript) uses
the same exchange and saved acceptance with a separate policy for JSON
actions. Each reservation has its own price limit. The echo command keeps
its original 0.40 test credit limit.

## Check the bytes first

Run these commands from the root of the proof-of-concept repository.
The reader uses built-in Node.js modules. It was tested on Node.js 26.3.0
with raw public key support for SLH-DSA and ML-DSA. Python 3 runs the
standard's export and scoring commands. This part needs no WWAP SDK.

```sh
git clone https://github.com/worldwideagent/wwaa-spec.git run/echo-spec
git -C run/echo-spec checkout --detach 7c7ae5bfd91e9df322d13527d933ad2206a8a547
export WWAP_STANDARD="$PWD/run/echo-spec/standard"
python3 "$WWAP_STANDARD/conformance.py" export core > run/echo-input.json
node tools/service_examples/echo/score.mjs < run/echo-input.json > run/echo-output.json
python3 "$WWAP_STANDARD/conformance.py" score core < run/echo-output.json
node --test tools/service_examples/echo/check_price.mjs tools/service_examples/echo/check_balance.mjs \
  tools/service_examples/echo/check_lists.mjs tools/service_examples/echo/check_returns.mjs \
  tools/service_examples/echo/check_bodies.mjs tools/service_examples/echo/check_offer.mjs \
  tools/service_examples/echo/check_extension.mjs tools/service_examples/echo/check_forms.mjs \
  tools/service_examples/echo/check_authority.mjs tools/service_examples/echo/check_memories.mjs \
  tools/service_examples/echo/check_decisions.mjs
```

Expect 928 passes across all 21 Core groups. [The reader](score.mjs)
shares [the byte operations](bytes.mjs) with the live caller. The live
buyer reads the frame operation registry and Core record schema. The
offline body checks also read the body schema and error registry.
The form checks add the bindings, extensions and signature suite registries.
The authority checks use the signer and purpose from the record type registry.
The offer checks read the service kinds, uses, rails, refund rules and payee roles.
An unavailable signature algorithm stops the
run. A failed signature check returns a boolean. The separate price tests
cover the spending limit, payees, receipt links and remaining holds.

## Check the form of one record

The [message reader](bodies.mjs) and the [record reader](forms.mjs)
share a small [schema reader](shape.mjs). They answer different questions.
For example, a lookup message needs a record and its evidence. If the
record inside is a close, the message can pass while the record gives
`BINDING_MISMATCH`. A record type the reader does not implement gives
`UNSUPPORTED_RECORD`.

The 166 `core/forms` cases start with decoded objects. The reader checks
fields, ordering, sizes, extension declarations and the spelling of
signature values. It expands the size example before counting bytes.
The signatures in this exercise are placeholders. A pass says nothing
about who signed, what they may do or whether a record is current.
The live buyer never takes a form result as permission to spend.

## Check who can speak for an identity

[Read an identity](identity.mjs) from its first record or continue a
confirmed history. When keys change, count the old and new sets separately.
A shared key can count once in each. If the change is valid, older evidence
in a later message cannot bring the old keys back.

[Check a statement](authority.mjs) against the newest records the reader
has. A working key needs a delegation for the right purpose. A revocation
the reader has already seen still counts if the sender leaves it out.
For example, a service desk can ask a question until its grant expires or
is revoked. It cannot keep asking by sending only the original grant.

The exercises cover 60 histories, 71 statements and 19 signed listings.
Each starts with fresh state and the supplied history. The reader returns
one decision per case. A real verifier must also keep the evidence and
its highest verified sequence across restarts. The live caller continues
to require the directly signed records described below.

## Check a grant after a restart

The [memory exercise](memories.mjs) starts with verified records for one
identity. Each of the 25 scenarios describes the records a reader receives,
the space it has for revocations and when someone tries to use a grant.
Labels stand for exact grants here. Real key changes name their digests.

Suppose a verifier restores a backup at 10:00:00. Even an answer arriving
at 10:00:30 could be for a question it asked before the restore. It keeps
reporting `as-of` and answers a spending request with `BUSY` until it has
an answer to a fresh question asked at a later instant. If it asked at
10:00:01 and got the answer at 10:00:30, that information is already
29 seconds old.

## Check a purchase over time

The [provider](provider.mjs) and a separate [record keeper](keeper.mjs)
both decide what happened to the same acceptance. They use the
[same checks](decision.mjs) for the quote, price and spending limit.
Each exercise starts with empty books and assumes the evidence has
already been verified.

- The provider counts delivery time from the first acceptance. A retry
  cannot restart it. Without a saved answer or an outstanding effect
  the operation fails at the deadline and the provider releases its hold.
- A separate keeper counts from the expiry of the acceptance. A signed
  answer can ask for zero and release the whole hold. That still records
  an accepted purchase. A refusal would release the same amount but tell
  the buyer something different.

The [tests](check_decisions.mjs) cross midnight, compare exact balances
beyond the range of safe JavaScript numbers and interrupt a keeper before
it confirms its decision. Maps here stand in for durable records. Passing
these offline cases does not turn the live echo caller into a payment service.

## Check who agreed to a change

The [extension checks](extension.mjs) separate two questions in
[WIR-005](https://github.com/worldwideagent/wwaa-spec/blob/7c7ae5bfd91e9df322d13527d933ad2206a8a547/standard/core.md#32-extensions).

- Where does the change apply? A receipt can fall under the extension
  because it names this purchase. A list of open operations cannot,
  even if it lists just this one purchase.
- Who agreed? A buyer who accepts a quote naming the change has signed
  a direct reference to that quote. A separate payee who stands to lose
  money must also agree. Following a chain through other records cannot
  supply that signature.

These two exercises use shortened records. The signatures and structure
are assumed checked. The inputs name everyone affected and use
`critical_extensions` to indicate the change. This check alone cannot
decide whether an unfamiliar rule is acceptable. The live buyer still
accepts only the extensions it understands.

## Decide whether a quote fits a request

The [offer exercise](offer.mjs) starts after record and signature checks.
The provider compares the input bytes, media type, rights and required
profiles with what it offers. An empty payment list leaves the choice
open. If a priced service shares only the free rail with a caller who
listed ways to pay, the provider replies with `NOT_AVAILABLE`.

The caller checks the original request digest, parties, service, rights
and profile selection. Both the live buyer and this exercise check the
quote's own deadline. A request that expired at 11:00 can have a quote
that runs until 11:05. The buyer can accept it at 11:04:59. At 11:05
the quote has expired. The five-minute clock allowance applies only to
the start.

The offline exercise checks the price unit, payment method, record
keeper, payee totals and paid retention period. The live buyer accepts
only its configured provider, rail and spending limit. The separate
bridge exercise changes units with exact integers. A WWAP buyer
refuses an unexpected exponent.

## Check the message before the records

The [body reader](bodies.mjs) checks the 79 `core/bodies` inputs from
the published table and schemas. For example, a quote must bring its
documents with it. A Submit request can carry files in parts. Each file
must occur once and a record in the message must name its digest.

The reader checks the outer message. A well-formed lookup can report a
refusal without the original papers. That alone cannot release a payment.
The [reservation example](../actions/README.md#book-from-javascript)
checks the signed decision against the buyer's saved acceptance and the
record keeper named in the quote. An error reply is never that decision.

## Compare one reply with a saved purchase

The [reply exercise](replies.mjs) starts after signature and authority
checks. It reuses the [payment checks](balance.mjs) for amounts, names
and payees. Here `accepted` means that the record passed its check.

- An answer can match the acceptance while the buyer still lacks a
  decision. With `beside`, it `counts` if the provider's ready operation
  names it or the keeper's receipt names it and shows a charge. Even
  after a full return, the receipt still shows the original charge.
- With `first`, the buyer checks whether the provider asked for money
  after its delivery time ran out. The last second before that instant
  is in time. At that instant a positive charge gives `late_charge`
  true. A free answer does not.

These are separate checks. A valid answer by itself cannot free the money
set aside for the purchase.

## Account for an outside payment that is taken back

The [balance exercise](returns.mjs) follows one owner and one asset
under WIR-059. It takes checked, abbreviated records and keeps amounts
in integer units. An outside payment can still be taken back after the
keeper lets the owner spend it. Money still waiting for a different
payment stays untouched.

Suppose 2,000 units became available at noon. The owner spent 1,500.
Later the keeper receives a return for 1,800.

| Signed by the rail | Free now | Owner owes | Keeper loses |
| --- | ---: | ---: | ---: |
| One second before noon | 0 | 1,300 | 0 |
| Exactly at noon | 500 | 0 | 1,800 |

Here noon is the cutoff written on the original deposit. Its signed
terms and the signed time of the return decide who bears the loss.
The arrival time determines which funds are available to pay it.
Receiving the same return again changes nothing. Only a `collect` step
uses later funds for a debt. The exercise applies them in arrival order.

This runs offline. It leaves purchases and seller receipts alone.

## Read the next page after a lost host

The 30 `core/lists` cases exercise [one page at a time](lists.mjs)
under WIR-055. They start after record and signature checks. The
requester checks the parties and nonce, then reads the greatest digest
across the operations and other entries. When `more` is true that digest
goes in `after` on the next request. A page with no such digest cannot
ask the reader to continue.

The two results answer different questions. `ask_after` tells the reader
where to resume. `change_applied` tells it whether the issuer reports the
required identity sequence and effective revocations. Even the last page
can arrive before those changes. This offline example does not decide
whether to buy a replacement.

## Check what a single purchase leaves available

The 65 `core/set-aside` inputs exercise [the balance calculation](balance.mjs).
The exercise assumes that a caller has already checked the record formats,
signatures and authority. It uses one quote and acceptance, with no Ledger
proofs. It does not move money. The live echo still uses its own stricter
[price and receipt checks](price.mjs).

Some exercises enable a second name for a record. The reader computes
both names from each paper it has. A refund can refer to the first receipt
under either name. An answer that arrives later can still limit what a
payee receives. The live call uses the ordinary Core name.

```js
import { position } from './balance.mjs';

const { balance, conflict } = position(quote, acceptance, evidence);
console.log(balance.spent, balance.held, balance.free);
if (conflict || balance.errors) console.warn('Keep these records and review the purchase');
```

Supply every operation, answer and receipt for that acceptance in
`evidence`. Run it again when another record arrives. Amounts are decimal
strings in the asset's smallest unit. A missing reply leaves the full
limit on hold. A later signed answer can show that a receipt paid too much.
If two receipt histories disagree, keep both and warn the user. The
calculation uses the one that releases less, then the one showing more spent
if the available amounts tie (WIR-041).

## Recover an answer from a Go seller

Keep `WWAP_STANDARD` set. This [check](check_go.mjs) uses Node.js and Go 1.27.
It builds the node project's test peer. There is no Python seller in this run.

```sh
git clone https://github.com/worldwideagent/wwaa-node.git run/echo-node
git -C run/echo-node checkout --detach 144daf9b65ec878e544b7241012fbea40194f598
export WWAA_CORE_PEER="$PWD/run/echo-seller.test"
(cd run/echo-node && go test -c -o "$WWAA_CORE_PEER" ./internal/wwap)
node --test tools/service_examples/echo/check_go.mjs
```

The Go seller commits the answer, drops the HTTPS reply and reopens its
journal. The buyer reads the signed list, then looks up the operation.
The two sides compare the digests of the quote, acceptance, answer and
content. The buyer can then
read the result with the seller offline. This runs once for free and once
for 0.40 test credits. In the paid run the buyer and seller also compare
the digest of the signed receipt. The Go fixture charges in revision 1.

## Recover an answer from a Python seller

Keep `WWAP_STANDARD` set. Use Python 3.11 or newer. If you already installed
the [booking example's SDK](../actions/README.md#run) at the commit below,
run just the last command.

```sh
git clone https://github.com/worldwideagent/wwaa.git run/wwap-sdk
git -C run/wwap-sdk checkout --detach 79d15755c2a0826b31ddc40442be7998cfb1d020
python3 -m venv .venv/wwap
.venv/wwap/bin/python -m pip install ./run/wwap-sdk/wwaa
.venv/wwap/bin/python -I -B tools/service_examples/echo/check_echo.py -v
```

[The fixture](check_echo.py) gives the caller the provider identity and
the certificate for each loopback address. Each attempt runs a fresh
Node.js process. The first three scenarios use the frame stream throughout.

| Lost replies | Requests after the first acceptance | Executions |
| --- | --- | --- |
| None | None | 1 |
| Acceptance | One list, then one lookup | 1 |
| Acceptance and the first lookup | One list and one lookup after each loss | 1 |

Two more scenarios switch [the binding](binding.mjs) after a lost reply.
Accept over HTTPS and look up over a TLS frame stream, then try the
opposite direction. Each run has one acceptance, one list, one lookup and one
execution. The test supplies a trusted address for each connection.
It compares the seller's record and content digests before each lost
reply with the buyer's final result. Each lookup uses a fresh nonce.

Two paid runs cover immediate delivery and losing both the HTTPS reply
and a lookup on the stream. The Python fixture records a hold before
charging. The first receipt the buyer sees is revision 2. A reader can
check the signed current amounts and the form of the previous digest
without having the earlier receipt. It cannot verify the full history
from that digest alone. A separate seller asks for 0.41 test credits.
The buyer stops after the quote. No acceptance, execution or sale occurs.

Two more runs quote 40 minor units including an optional glossary.
The echo never uses the glossary. The signed answer lists the reduced
amounts in quote order under `charge/1` (WIR-041).

| Provider and glossary in the quote | Amounts in the answer | Limit (`amount`) | Actual payment (`charged`) |
| --- | --- | ---: | ---: |
| 15 and 25 | 15 and 0 | 40 | 15 |
| 0 and 40 | 0 and 0 | 40 | 0 |

In the second run the buyer loses the first reply and looks up the
same purchase after restart. A receipt that just releases a hold
would also show zero. Only a receipt naming this signed answer
confirms the zero charge. The receipt can split or reorder payees,
so the check adds the amounts for each identity and role (WIR-036).

1. [The caller](caller.mjs) checks the signed manifest, chooses the exact
   text format offered and asks for a quote. [The exchange](exchange.mjs)
   requires the provider to be the keeper. [The price check](price.mjs)
   requires a zero price on `none`. On `test-credit` it requires one to
   forty minor units of `test:credit` at exponent 2. The provider can
   also quote one source of its own. The quote must allow at least
   a day for recovery.
2. Before sending, it saves the signed evidence, the exact acceptance
   frame or HTTPS body and the amount set aside. The seller records the execution.
3. On a lost reply, the fixture restarts the seller without the echo
   handler. A fresh process checks that the signed list names the
   saved purchase. The buyer then uses the original operation key and acceptance
   digest for lookup. It checks the provider's records and returned
   content against the original purchase. A paid answer requires a signed
   receipt naming the answer for the agreed amount after any reduction,
   with nothing still chargeable. Subtract the amount already returned
   to get the net payment.
   A lost reply leaves the full amount set aside, even after a timeout.
4. With the seller offline the caller checks the saved answer again.
   A different service, message, payment method, stored limit or reply
   fails the check.

## Try another local seller

Use a new private directory for one synthetic purchase. Place the
seller's test CA in `ca.pem` there. Obtain the seller's identity separately.
The address must be on 127.0.0.1. Run the caller with the directory, port,
identity, service, message and binding.

```sh
node tools/service_examples/echo/caller.mjs "$DIR" "$PORT" "$IDENTITY" echo "snow 雪 ☃" https
```

The signed offer must allow `read` and the same text type in both
directions, either `text/plain` or `text/plain; charset=utf-8`. For a
separate paid test use a fresh directory and append `test-credit` after
`https`. Use no extra documents or profiles and return the input
bytes unchanged. For a lookup, return both original signed records in
`with`. Keep the same directory, identity, service, text and payment
method when retrying.
Use `frame-stream` for a TLS stream. A completed result is read locally.

## Inspect one saved purchase

After a lost reply, ask the seller what it has recorded. Append the
same payment method and `inspect`. For the free HTTPS example, run

```sh
node tools/service_examples/echo/caller.mjs "$DIR" "$PORT" "$IDENTITY" echo "snow 雪 ☃" https none inspect
```

This command requires the original `pending` file. It only sends
`open-operations`. The test expects a complete, signed page with one
ready purchase. Its operation key and acceptance digest must match
the saved acceptance. The command leaves the files unchanged.

Both a free echo and a fully paid echo can have `still_chargeable`
equal to zero. This field tells how much more the seller could take.
Repeat the original command without `inspect` to fetch the answer
and check any actual charge against the receipt. A missing entry or
an incomplete page gives no permission to buy again.

## Limits

Each directory holds one operation on a trusted temporary filesystem.
The [reservation buyer](../actions/README.md#recover-a-customer-decision)
can use the original identity for a separate free customer action.
The original purchase
stores a disposable private key in an unencrypted file with mode 0600.
There is no off-host backup. Use only local test sellers and synthetic data.
The example accepts one initial identity key and direct working keys.
Test credits have no value. The live example can follow a single line of
receipt revisions, including partial and full returns. See the
[reservation test](../actions/README.md#check-a-later-payment).
It excludes real payments, changes of key, revocations and profiles.
It handles only one critical extension, `charge/1` on an answer.
It checks a subset of Core and has no claim to general conformance.

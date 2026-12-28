# Build a caller from Core

The JavaScript caller sends a free text echo over HTTPS or a TLS stream. A
Python seller can disappear after it executes the request, before the
answer reaches the caller. The caller reopens its files and asks what
happened, even when the seller has stopped offering echoes.

## Check the bytes first

Run these commands from the root of the proof-of-concept repository.
The reader uses built-in Node.js modules. It was tested on Node.js 26.3.0
with raw public key support for SLH-DSA and ML-DSA. Python 3 runs the
standard's export and scoring commands. This part needs no WWAP SDK.

```sh
git clone https://github.com/worldwideagent/wwaa-spec.git run/echo-spec
git -C run/echo-spec checkout --detach a30ea229b3e3bdfa44c0087ccdce42d291dea15c
export WWAP_STANDARD="$PWD/run/echo-spec/standard"
set -- core/encoding core/digests core/signatures core/frames
python3 "$WWAP_STANDARD/conformance.py" export "$@" > run/echo-input.json
node tools/service_examples/echo/score.mjs < run/echo-input.json > run/echo-output.json
python3 "$WWAP_STANDARD/conformance.py" score "$@" < run/echo-output.json
```

Expect 58 passes across these four groups. [The reader](score.mjs)
uses [the byte operations](bytes.mjs) used for the live call. The only
standard files the JavaScript modules read are the operation registry
and the Core record schema. An unavailable signature algorithm stops the
run. A failed signature check returns a boolean.

## Recover an answer from a Go seller

Keep `WWAP_STANDARD` set. This [check](check_go.mjs) uses Node.js and Go 1.27.
It builds the node project's test peer. There is no Python seller in this run.

```sh
git clone https://github.com/worldwideagent/wwaa-node.git run/echo-node
git -C run/echo-node checkout --detach d903349a8f6b67fb2e4b92197551c4193b24f84c
export WWAA_CORE_PEER="$PWD/run/echo-seller.test"
(cd run/echo-node && go test -c -o "$WWAA_CORE_PEER" ./internal/wwap)
node --test tools/service_examples/echo/check_go.mjs
```

The Go seller commits the answer, drops the HTTPS reply and reopens its
journal. The buyer looks up the operation. The two sides compare the
digests of the quote, acceptance, answer and content. The buyer can then
read the result with the seller offline.

## Recover an answer from a Python seller

Keep `WWAP_STANDARD` set. Use Python 3.11 or newer. If you already installed
the [booking example's SDK](../actions/README.md#run) at the commit below,
run just the last command.

```sh
git clone https://github.com/worldwideagent/wwaa.git run/wwap-sdk
git -C run/wwap-sdk checkout --detach bd4f0545cfe9b3e8ab88cd443e146bdd3033e527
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
| Acceptance | One lookup | 1 |
| Acceptance and the first lookup | Two lookups | 1 |

Two more scenarios switch [the binding](binding.mjs) after a lost reply.
Accept over HTTPS and look up over a TLS frame stream, then try the
opposite direction. Each run has one acceptance, one lookup and one
execution. The test supplies a trusted address for each connection.
It compares the seller's record and content digests before each lost
reply with the buyer's final result. Each lookup uses a fresh nonce.

1. [The caller](caller.mjs) checks the signed manifest, chooses the exact
   text format offered and asks for a quote. [The exchange](exchange.mjs)
   accepts only a zero price on the `none` rail with the provider as keeper.
2. Before sending, it saves the signed evidence, the exact acceptance
   frame or HTTPS body and the amount set aside. The seller records the execution.
3. On a lost reply, the fixture restarts the seller without the echo
   handler. The buyer uses the original operation key and acceptance
   digest for lookup. It checks the provider's records and returned
   content against the original purchase.
4. With the seller offline the caller checks the saved answer again.
   A different service, message, stored limit or reply fails the check.

## Try another local seller

Use a new private directory for one synthetic purchase. Place the
seller's test CA in `ca.pem` there. Obtain the seller's identity separately.
The address must be on 127.0.0.1. Run the caller with the directory, port,
identity, service, message and binding.

```sh
node tools/service_examples/echo/caller.mjs "$DIR" "$PORT" "$IDENTITY" echo "snow 雪 ☃" https
```

The signed offer must allow `read` and the same text type in both
directions, either `text/plain` or `text/plain; charset=utf-8`. Use a free
quote on `none`, no extra documents or profiles, and return the input
bytes unchanged. For a lookup, return both original signed records in
`with`. Keep the same directory, identity, service and text when retrying.
Use `frame-stream` for a TLS stream. A completed result is read locally.

## Limits

This is a single-operation test on a trusted temporary filesystem. It
stores a disposable private key in an unencrypted file with mode 0600.
There is no off-host backup. Use only local test sellers and synthetic data.
The example accepts one initial identity key and direct working keys.
It excludes changes of key, revocations, payments, profiles and
extensions that require processing. It checks a subset of Core and has
no claim to general conformance.

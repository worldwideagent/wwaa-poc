# Build a caller from Core

The JavaScript caller sends a free text echo over a local TLS stream. A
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

## Recover an answer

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
Node.js process. The three checks differ only in which replies are lost.

| Lost replies | Requests after the first acceptance | Executions |
| --- | --- | --- |
| None | None | 1 |
| Acceptance | One lookup | 1 |
| Acceptance and the first lookup | Two lookups | 1 |

1. [The caller](caller.mjs) checks the signed manifest, chooses the exact
   text format offered and asks for a quote. [The exchange](exchange.mjs)
   accepts only a zero price on the `none` rail with the provider as keeper.
2. Before sending, it saves the signed evidence, the exact acceptance
   frame and the amount set aside. The seller records the execution.
3. On a lost reply, the fixture restarts the seller without the echo
   handler. The buyer uses the original operation key and acceptance
   digest for lookup. It checks the provider's records and returned
   content against the original purchase.
4. With the seller offline the caller checks the saved answer again.
   A different service, message, stored limit or reply fails the check.

This is a single-operation test on a trusted temporary filesystem. It
stores a disposable private key in an unencrypted file with mode 0600.
There is no off-host backup. Use only the test fixture and synthetic data.
The example accepts one initial identity key and direct working keys.
It excludes changes of key, revocations, payments, profiles and
extensions that require processing. It checks a subset of Core and has
no claim to general conformance.

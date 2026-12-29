# Receive a public listing after the publisher disconnects

A publisher leaves a signed listing with a mailbox while the buyer is
offline. The buyer returns after the publisher has stopped. It can read
the original listing from disk with both peers offline, then confirm
delivery when the mailbox comes back.

## Try it

From the proof-of-concept repository root, use Node.js 26.3.0 and
Python 3.11 or later. The [reader](reader.mjs) uses Node.js built-ins
and three files from the published draft. It reads the Core and Mesh
schemas and the frame operation registry. The [Python test](check_reader.py)
uses a separate SDK environment to run the publisher and mailbox.

```sh
git clone https://github.com/worldwideagent/wwaa-spec.git run/mail-spec
git -C run/mail-spec checkout --detach 0f3813ce2210d137cf27d1d573b763a36832214c
export WWAP_STANDARD="$PWD/run/mail-spec/standard"
node --test tools/service_examples/mail/check_inbox.mjs

git clone https://github.com/worldwideagent/wwaa.git run/mail-sdk
git -C run/mail-sdk checkout --detach d31db93d3a7478ef0a6800cf1f62ac2c8fbfecc7
python3 -m venv .venv/mail
.venv/mail/bin/python -m pip install ./run/mail-sdk/wwaa
.venv/mail/bin/python -B tools/service_examples/mail/check_reader.py -v
```

Expect three JavaScript tests and one live exchange. The live test uses
loopback, fresh identities and a temporary folder containing a test
signing key. Keep that folder private. Each reader command runs in a
new process. Pure Python signatures can take a few minutes.

## What to look for

1. The buyer gives the publisher a destination. The mailbox agrees to
   serve it. The publisher gets a signed custody receipt for a parcel
   that expires before its listing.
2. The buyer receives a trusted invitation with the exact mailbox,
   address, key pins, mesh and expected publisher. It checks the pin on
   the TLS connection before sending its signed question. The
   [inbox](inbox.mjs) checks the signed reply against that question,
   then checks the enclosed listing against the expected publisher.
3. `read` saves the signed exchange and a delivery confirmation before
   sending any confirmation. `show` verifies the saved exchange at the
   original observation time. It makes no claim about availability now.
   A second read leaves the saved bytes unchanged.
4. Discard the first successful response to `confirm`. Restart the
   mailbox and repeat the same signed confirmation. Both attempts
   return `kept`. The next read is empty. The publisher still has
   evidence of custody only. Delivery never books or charges anything.

The example accepts one readable inline parcel with the `sample`
listing for `/demo/sample` of kind `answer`. It assumes one local reader,
initial identities with one signing key and direct delegations. It
omits file parcels, sealed messages, key rotation and general discovery.
Use only public test data. For a booking, start with a fresh offer and
the [reservation example](../actions/README.md).

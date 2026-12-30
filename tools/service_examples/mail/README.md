# Receive a public listing after the publisher disconnects

A publisher leaves a signed listing with a mailbox while the buyer is
offline. The buyer returns after the publisher has stopped. It can read
the original listing from disk with both peers offline, then confirm
delivery when the mailbox comes back.

## Try it

Set `WWAP_STANDARD` using the [public draft](../WWAP.md#public-draft).
The [reader](reader.mjs) uses Node.js built-ins
and three files from the published draft. It reads the Core and Mesh
schemas and the frame operation registry. The [Python test](check_reader.py)
uses the [Python SDK](../WWAP.md#python-sdk) to run the publisher and
mailbox. Run these commands from the proof-of-concept repository root.

```sh
node --test tools/service_examples/mail/check_inbox.mjs
.venv/wwap/bin/python -B tools/service_examples/mail/check_reader.py -v
```

Expect five JavaScript tests and one live exchange. The live test uses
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
   [inbox](inbox.mjs) checks the signed reply against that question.
3. The first `read 0` asks for the name and size alone. The reader
   repeats the question from the beginning with a fresh nonce and
   exactly that many bytes. Using `next` here would skip the parcel,
   even when `more` is false. The reader stops if the parcel changes
   or disappears. A plain `read` asks for the full allowance at once.
4. After checking the enclosed listing against the expected publisher,
   the reader saves the signed exchange and a delivery confirmation before
   sending any confirmation. `show` verifies the saved exchange at the
   original observation time. It makes no claim about availability now.
   A second read leaves the saved bytes unchanged.
5. Discard the first successful response to `confirm`. Restart the
   mailbox and repeat the same signed confirmation. Both attempts
   return `kept`. The next read is empty. The publisher still has
   evidence of custody only. Delivery never books or charges anything.

The example accepts one readable inline parcel with the `sample`
listing for `/demo/sample` of kind `answer`. It assumes one local reader,
initial identities with one signing key and direct delegations. It
omits file parcels, sealed messages, key rotation and general discovery.
Use only public test data. For a booking, start with a fresh offer and
the [reservation example](../actions/README.md).

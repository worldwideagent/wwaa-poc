# OpenStay booking recovery · WWAA v5.6

## One lost acknowledgement, two possible outcomes

A guest signs a booking and gets no acknowledgement. The request might still be in transit, or the host might already have booked the stay. In this example the guest holds 10 test credits and reserves 8 for the first host. A status lookup leaves 2 available while delivery remains uncertain.

OpenStay implements a local subset of [WWAP-COMMERCE-CLOSE/1.0](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md). The UI handles one guest and one exclusive stay. The order, inventory and payment roles share a trusted local transaction. No payment provider, production identity or real property is connected.

## Run locally

Use a single-user machine. The owner stores a disposable key in its private database. Local browser access to this fixture lets the user exercise the test grant. Keep the database, its writer file and downloaded records private.

Set up Python 3.12 once from the repository root.

```sh
python3.12 -m venv .venv/checkout
.venv/checkout/bin/python -m pip install fastapi==0.168.1 uvicorn==0.58.0 httpx==0.29.0 pydantic==2.14.4 jinja2==3.1.6 python-multipart==0.0.36 'cryptography>=45,<47' rfc8785==0.1.4 pytest==9.2.0 'jsonschema>=4.18,<5'
make checkout
```

Open the printed address. The launcher reserves two loopback ports and starts the owner and OpenStay in separate processes. It uses a fresh random token and a new private directory under the generated run directory. Ctrl+C stops both processes. It leaves the database and its adjacent writer file together. A new run starts with a new account. Other demos can remain running.

For a noninteractive run, use `make checkout-check`. It uses a temporary directory, verifies the forms and downloads the evidence through the same browser routes. The launcher stops both services and discards these temporary records on exit.

## Follow the booking

1. Select **Reserve 8 credits for host A**. This signs and journals a pending instruction. Select **Check status** several times. No booking is created.
2. Select **Close before delivery**. The service durably records `FENCED_UNUSED` and releases the reservation. Download the three owner records.
3. Deliver the delayed copy. The same refusal survives. Confirm that you still need one stay, reserve host B and deliver that instruction. The result becomes `EFFECT_FINAL` and one payment consumes 8 credits.
4. Cancel that confirmed stay separately. The compensating record links the original payment to a 6-credit refund. With a 2-credit agreed fee the net policy leaves 8 available.

In a new run, deliver A first. A close request against a confirmed booking returns its existing effect. Cancellation after acceptance requires the explicit remedy. The five-minute acceptance deadline stops new executions. It never releases funds. At the one-hour recovery threshold a pending order enters `COVERAGE_BREACH`. You can close the order to stop execution, but the exposure remains held and replacement is blocked. Conflicting authenticated evidence also stops the choice and retains the disputed amount once. This fixture has no automated repair or adjudication.

## Local wire contract

The opt-in SDK extension uses `/agent/v1/commerce-close/1.0` with a single local bearer grant. It does not modify the generated v1 API. Host applications have no signing key.

| Request | Effect |
| --- | --- |
| GET base or GET `/{op}/status` | Inspect only. Pending observations grant no release. |
| POST `/prepare` | Supply `target`, nullable `previous` and a stored `request_id`. A successor must also present the current `previous_generation` and `confirm_need: true`. The owner checks closure and funding in the reservation transaction. The same request with the same ID returns the operation that the first one created. |
| POST `/{op}/EXECUTE` | Supply the exact `intent_digest` and a stable `request_id`. Check expiry under the writer lock and apply at most once. |
| POST `/{op}/CLOSE` | Supply the original digest and a separate request ID. Fence an unused operation or recover the actual effect. |
| POST `/{op}/REVERSE` | Supply the original digest and a distinct remedy request ID. Compensate the known charge once under the pinned fee. |

Each command ID is bound to its operation, action and original intent. Reusing it for a different command fails with HTTP 409. The refusal names the operation that stands in the way, if there is one. A replay acknowledges the recorded decision version and returns the current history, including any later reversal. The owner commits the effect and a sealed record of the receipt inputs before signing the terminal reply. If delivery fails, status can reconstruct the same receipts from the committed decision without changing the journal.

The UI exports a JSON timeline with the original instruction, accounting and signed [owner receipts](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/conformance/receipts/receipt.schema.json). For this test adapter only, each detached signature is standard Base64 Ed25519 over the ASCII profile name, one zero byte and RFC 8785 JSON without the signature field. The fixture uses SHAKE256 with 48 output bytes for its local content digests. Trust the owner key independently. The key inside an export cannot establish its own authority.

## Verification and limits

```sh
make close-test
make checkout-check
# Optional published schema validation with a local copy of worldwideagent/wwaa-spec
make checkout-check WWAA_SPEC_DIR=../wwaa-spec/docs/v5.6
```

The first command uses the existing offline protocol test image after `make setup`. To run directly in the Python environment use `PYTHONPATH=protocol .venv/checkout/bin/python -m pytest tests/protocol/commerce_close`. The optional schema check requires the [pinned v5.6 edition](MIGRATION-5.6.md#source-editions). It verifies the published file digest and validates each downloaded receipt locally. The schema checks structure. Signature and journal checks belong to the owner.

The SDK client checks that one reply is consistent in itself. It refuses records for a different quote or different terms, open child operations, final records without evidence and effect references that do not match the outcome. It does not verify signatures or read the journal. Use it only with an owner that you trust.

The first 16 tests mirror the chapter's case numbers. Additional regressions exercise interrupted delivery, command replay, delayed admission, stale replacement, conflicting evidence, missing history and late closure. The table distinguishes the supported local model from deployment work.

| Cases | Exercised locally | Further evidence a deployment needs |
| --- | --- | --- |
| CLS-T01–05 | Delayed first execution, response loss, competing transactions, rollback, status and key binding | Independent delivery routes, key retention after archival and inter-service crashes |
| CLS-T06–09 | Sealed three-role manifest without children, a stale journal checked against a separate SQLite witness, lost reply, both capture orders | Dynamic child and alias discovery, independent offline rights, rollback of both files and independent payment finality |
| CLS-T10–12 | Gross and net refund policy, concurrent paid and free successor claims, signed field substitution | Independent delegates, other assets and actual issuer succession |
| CLS-T13–14 | Compare a read-only export with the live writer and quarantine a conflicting authenticated record | Portable writer transfer, evidence exchange and adjudication |
| CLS-T15–16 | Unresolved exposure remains reserved, with a one-hour coverage breach that retains exposure and a suggested next check | Funded extensions, demurrage shares, liens, individual owner outages and automated review dispatch |

The test fixture uses one principal, one SQLite writer, local wall-clock samples and attached rollback journals. It has no offline writers. A restored stale primary fails against the current writer file. Copying or reverting both stores falls outside that guarantee. The original Docker story does not expose these new owner endpoints. Its reconciliation checks the original operation and sends nothing.
The local fixture assumes a trustworthy clock that never goes backwards across restarts. A read-only status response cannot durably latch an observed deadline. A clock reset can therefore make an expired pending instruction appear executable again. Disable automatic execution on hosts without time continuity and reconcile pending operations before resuming. A recorded late closure retains its review state.

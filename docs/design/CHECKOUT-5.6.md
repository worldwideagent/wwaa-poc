# OpenStay booking recovery · WWAA v5.6

## One lost acknowledgement, two possible outcomes

A guest signs a booking and gets no acknowledgement. The request might still be in transit, or the host might already have booked the stay. In this example the guest holds 10 test credits and reserves 8 for the first host. A status lookup leaves 2 available while delivery remains uncertain.

OpenStay implements a local subset of [WWAP-COMMERCE-CLOSE/1.0](https://github.com/worldwideagent/wwaa-spec/blob/main/docs/v5.6/40-commerce-closure-and-replacement.md). The UI handles one guest and one exclusive stay. The order, inventory and payment roles share a trusted local transaction. No payment provider, production identity or real property is connected.

## Run locally

Use Python 3.12 from the repository root and an empty private directory for a new run. The following standalone setup keeps the checkout separate from the Compose test ledger. Run on a single-user machine. The disposable owner key stays in the service database. The local browser can exercise the fixture grant.

```sh
python3.12 -m venv .venv/checkout
. .venv/checkout/bin/activate
python -m pip install fastapi uvicorn httpx pydantic jinja2 python-multipart 'cryptography>=41' rfc8785==0.1.4 pytest
export WWAA_CLOSE_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export WWAA_CLOSE_DB="$(mktemp -d)/checkout.sqlite"
export WWAA_PUBLIC_ORIGIN=http://127.0.0.1:8082
unset WWAA_NODE_URL
PYTHONPATH=protocol python -m wwaa_services.agent_node.close_service &
owner_pid=$!
PYTHONPATH=sdk:apps/openstay_host python -m openstay_host
```

Visit [booking recovery](http://127.0.0.1:8082/stays/closure). The owner listener uses port 8096. Stop the UI with Ctrl+C and the owner with `kill "$owner_pid"`. To resume, keep the same database path and its adjacent writer file. To make another independent test account, select a fresh directory. Never commit these local files or the app token.

1. Select **Reserve 8 credits for host A**. This signs and journals a pending instruction. Select **Check status** several times. No booking is created.
2. Select **Close before delivery**. The service durably records `FENCED_UNUSED` and releases the reservation. Download the three owner records.
3. Deliver the delayed copy. The same refusal survives. Reserve host B and deliver that instruction. The result becomes `EFFECT_FINAL` and one payment consumes 8 credits.
4. Cancel that confirmed stay separately. The compensating record links the original payment to a 6-credit refund. With a 2-credit agreed fee the net policy leaves 8 available.

In a new run, deliver A first. A close request against a confirmed booking returns its existing effect. Cancellation after acceptance requires the explicit remedy. The five-minute acceptance deadline stops new executions. It never releases funds.

## Local wire contract

The opt-in SDK extension uses `/agent/v1/commerce-close/1.0` with a single local bearer grant. It does not modify the generated v1 API. Host applications have no signing key.

| Request | Effect |
| --- | --- |
| GET base or GET `/{op}/status` | Inspect only. Pending observations grant no release. |
| POST `/prepare` | Supply `target` and a nullable `previous`. Only the current closed predecessor can advance the private choice. |
| POST `/{op}/EXECUTE` | Supply the exact `intent_digest`. Apply once or return the earlier decision. |
| POST `/{op}/CLOSE` | Supply the same digest. Fence an unused operation or recover the actual effect. |
| POST `/{op}/REVERSE` | Compensate the known charge once under the pinned fee. |

The UI exports a JSON timeline with the original instruction, accounting and signed [owner receipts](https://github.com/worldwideagent/wwaa-spec/blob/main/docs/v5.6/conformance/receipts/receipt.schema.json). For this test adapter only, each detached signature is standard Base64 Ed25519 over the ASCII profile name, one zero byte and RFC 8785 JSON without the signature field. The fixture uses SHAKE256 with 48 output bytes for its local content digests. Trust the owner key independently. The key inside an export cannot establish its own authority.

## Verification and limits

```sh
PYTHONPATH=protocol python -m pytest tests/protocol/commerce_close -v
```

The 16 tests mirror the chapter's case numbers. The table distinguishes the supported local model from deployment work.

| Cases | Exercised locally | Further evidence a deployment needs |
| --- | --- | --- |
| CLS-T01–05 | Delayed first execution, response loss, competing transactions, rollback, status and key binding | Independent delivery routes, key retention after archival and inter-service crashes |
| CLS-T06–09 | Sealed three-role manifest without children, a stale journal checked against a separate SQLite witness, lost reply, both capture orders | Dynamic child and alias discovery, independent offline rights, rollback of both files and independent payment finality |
| CLS-T10–12 | Gross and net refund policy, concurrent paid and free successor claims, signed field substitution | Independent delegates, other assets and actual issuer succession |
| CLS-T13–14 | Compare a read-only export with the live writer and quarantine a conflicting authenticated record | Portable writer transfer, evidence exchange and adjudication |
| CLS-T15–16 | Unresolved exposure remains reserved, with a one-hour coverage alert and suggested next check | Funded extensions, demurrage shares, liens, individual owner outages and automated review dispatch |

The test fixture uses one principal, one SQLite writer, local wall-clock samples and attached rollback journals. It has no offline writers. A restored stale primary fails against the current writer file. Copying or reverting both stores falls outside that guarantee. The original Docker story does not expose these new owner endpoints. Its purchase reconciliation now checks the original operation without implicitly redispatching a payment hold or quote acceptance.

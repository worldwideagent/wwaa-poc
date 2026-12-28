"""Recover one free preview after losing the reply. Offline, public test keys only."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from offers import EXAMPLES, trial
import wwap_core as core
from make_core_vectors import test_key

NOW = "2026-12-27T10:00:00Z"
LATER = "2026-12-27T10:00:20Z"
END = "2026-12-27T10:05:00Z"
ASSET = {"asset_id": "fiat:EUR", "exponent": 6}
FREE = {**ASSET, "amount": "0"}


def identifier():
    return core.b64(secrets.token_bytes(16))


def read_frame(wire, code, *, reply=False):
    frame = core.unframe(wire)
    if frame["operation"] != code or frame["response"] != reply:
        raise core.Refused("BINDING_MISMATCH", "unexpected frame")
    core.check_body(core.OPERATIONS[code]["name"], frame["body"], reply)
    return frame["body"]


class DemoParty:
    """The draft's vector generator derives public test keys from labels."""

    def __init__(self, name):
        self.key = test_key("offline-preview-" + name)
        identity = self.sign("identity", sequence="0", identity=None, previous=None,
                             keys=[self.key["entry"]], threshold=1, next=None,
                             nonce=core.b64(name.encode().ljust(16, b".")), issued_at=NOW)
        self.state = core.identity_state([identity])
        self.id = self.state["identity"]
        self.evidence = {"identity_records": [identity], "delegations": [], "revocations": []}

    def sign(self, kind, **fields):
        record = {"type": "wwap." + kind, "version": 1, **fields}
        entry = self.key["entry"]
        signature = self.key["engine"].sign(core.signed_bytes(record), self.key["secret"])
        record["signatures"] = [{"suite": entry["suite"], "key_id": entry["key_id"],
                                 "value": core.b64(signature)}]
        return record

    def verify(self, record, kind, at=NOW):
        core.check_record(record, "wwap." + kind)
        core.check_signer(record, self.state, at)


def description(data):
    return {"media_type": "application/json", "digest": core.raw_digest(data),
            "size": str(len(data))}


def agree(service, client, seller):
    data = core.canonical({"preview": service})
    request = client.sign("request", request_id=identifier(), caller=client.id, audience=seller.id,
                          service_id=service, input=description(data), usage=["read"], payment=[],
                          required_profiles=["wwap:provider/1"], optional_profiles=[],
                          issued_at=NOW, expires_at=END)
    client.verify(request, "request")
    # The two peers have already agreed on this local service and test asset.
    core.check_request({"issuer": seller.id, "profiles": ["wwap:provider/1"],
                        "services": [{"service_id": service, "rights": ["read"],
                                      "input_types": ["application/json"]}]},
                       request, data, NOW, free=True)
    quote = seller.sign("quote", quote_id=identifier(), issuer=seller.id, caller=client.id,
                        request_digest=core.digest(request), service_id=service,
                        terms={"rights": ["read"], "deliver_within_seconds": 60,
                               "retain_seconds": 3600, "refund": "full-if-undelivered",
                               "documents": [], "payees": []},
                        price=FREE, rail="none", record_keeper=seller.id,
                        selected_profiles=["wwap:provider/1"], issued_at=NOW, expires_at=END)
    seller.verify(quote, "quote")
    core.check_quote(request, quote, NOW, [ASSET])
    acceptance = client.sign("acceptance", operation_key=identifier(), caller=client.id,
                             audience=seller.id, quote_digest=core.digest(quote), max_total=FREE,
                             issued_at=NOW, expires_at=END)
    return quote, core.frame(34, {"record": acceptance, "with": [], "evidence": client.evidence})


def lookup(saved):
    """A fresh client process receives only the exact saved acceptance bytes."""
    client = DemoParty("client")
    record = read_frame(saved, 34)["record"]
    client.verify(record, "acceptance", LATER)
    question = client.sign("lookup", caller=client.id, audience=record["audience"],
                           operation_key=record["operation_key"], acceptance_digest=core.digest(record),
                           nonce=identifier(), issued_at=LATER)
    return core.frame(35, {"record": question, "evidence": client.evidence})


def read_result(seller, quote, acceptance, reply):
    body = read_frame(reply, 35, reply=True)
    operation, answer = body["operation"], body["answer"]
    if operation is None or answer is None or body["content"] is None:
        raise core.Refused("BINDING_MISMATCH", "no complete preview")
    content = core.unb64(body["content"])
    seller.verify(operation, "operation", LATER)
    seller.verify(answer, "answer", LATER)
    core.check_reply(quote, acceptance, operation)
    core.check_reply(quote, acceptance, answer, content)
    if not core.answer_counts(quote, answer, [operation]):
        raise core.Refused("BINDING_MISMATCH", "answer not confirmed by ready operation")
    return core.parse(content)


def exercise(app):
    match = trial(app)
    if match["status"] != "trial":
        raise RuntimeError("no free trial available")
    service = match["capability"]
    client, seller = DemoParty("client"), DemoParty(app)
    quote, wire = agree(service, client, seller)
    provider = core.Provider([quote], balance=0)
    results = []

    def deliver(raw, at):
        record = read_frame(raw, 34)["record"]
        client.verify(record, "acceptance", at)
        if provider.accept(record, at) == "accepted":
            # In this single-threaded demo the provider completes work before any retry.
            content = core.canonical(EXAMPLES[app][1])
            key = record["operation_key"]
            answer = seller.sign("answer", operation_key=key, issuer=seller.id, audience=client.id,
                                 acceptance_digest=core.digest(record), content=description(content),
                                 sources=[], limits=["Synthetic preview only"], issued_at=at)
            provider.store(key, at)
            state = provider.finish(key, "ready", at, answer=answer)
            operation = seller.sign("operation", operation_id=identifier(), operation_key=key,
                                    issuer=seller.id, caller=client.id, acceptance_digest=core.digest(record),
                                    state=state, revision="2", recorded_at=at, code=None,
                                    answer_digest=core.digest(answer), receipt_digest=None)
            results.append({"operation": operation, "answer": answer, "content": core.b64(content),
                            "receipt": None, "with": [quote, record], "objects": [], "evidence": seller.evidence})
        return results[-1]

    with TemporaryDirectory() as folder:
        pending = Path(folder) / "acceptance.wwap"
        with pending.open("xb") as out:
            out.write(wire)
            out.flush()
            os.fsync(out.fileno())
        deliver(wire, NOW)  # Drop the reply. The provider keeps the signed result.
        result = subprocess.run([sys.executable, __file__, "--lookup"], input=pending.read_bytes(),
                                stdout=subprocess.PIPE, check=True)
        question = read_frame(result.stdout, 35)["record"]
        client.verify(question, "lookup", LATER)
        state = provider.lookup(question, LATER)
        if state != "ready":
            raise RuntimeError(f"unresolved operation: {state}")
        reply = core.frame(35, results[0], response=True)
        preview = read_result(seller, quote, read_frame(pending.read_bytes(), 34)["record"], reply)
        # A duplicate delivery by the transport must not repeat the calculation.
        if deliver(pending.read_bytes(), LATER) != results[0] or len(results) != 1:
            raise RuntimeError("duplicate delivery repeated the work")
    return {"service": service, "after_loss": "unknown", "lookup": state, "preview": preview,
            "calculations": len(results), "operations": len(provider.operations)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", default="OpenRide", choices=EXAMPLES)
    parser.add_argument("--lookup", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.lookup:
        sys.stdout.buffer.write(lookup(sys.stdin.buffer.read()))
    else:
        print(json.dumps(exercise(args.app), indent=2))

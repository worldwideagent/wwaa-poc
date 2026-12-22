"""Trusted local scenario harness, invoked in an isolated public SDK interpreter."""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wwaa_core.broker import Intent
from wwaa_core.canonical import b64, unb64
from wwaa_core.commerce import ClosureBroker, Owner, OwnerJournal, Purchase, Refused
from wwaa_core.mandate import Mandate

ROLES = ("ORDER", "INVENTORY", "PAYMENT")
AUTH = Mandate("guest", "desk", {"book"}, {"stay-A", "stay-B", "stay-C"}, set(), 100, 1000)


def booking(letter, price):
    return Purchase(
        "guest",
        Intent(letter, "book", f"stay-{letter}", price, "fixed", "one night"),
        f"quote-{letter}",
        tuple(Owner(role, role, f"{letter}-{role}") for role in ROLES),
        100,
        90,
    )


def consent(prior, proposed):
    return prior.op == "A" and proposed.op in {"B", "C"}


class Exercise:
    """The browser can select fixture events only. No submitted IDs, URLs, keys or amounts."""

    def __init__(self, directory):
        self.base = Path(directory)
        self.state = self.base / "events.json"
        self.a = booking("A", 8)
        self.events = []
        self.data = {"outage": False, "events": self.events}
        if self.state.exists():
            self.data = json.loads(self.state.read_text())
            self.events = self.data["events"]
        self.keys = {}
        for name in ("guest", *ROLES):
            file = self.base / name
            if not file.exists():
                with file.open("xb") as f:
                    f.write(Ed25519PrivateKey.generate().private_bytes_raw())
            self.keys[name] = Ed25519PrivateKey.from_private_bytes(file.read_bytes())

    def sign(self, name):
        return lambda data: b64(self.keys[name].sign(data))

    def verify(self, issuer, data, signature):
        try:
            self.keys[issuer].public_key().verify(unb64(signature, 64), data)
            return True
        except (ValueError, InvalidSignature, KeyError):
            return False

    def broker(self):
        return ClosureBroker(self.base / "broker.sqlite", AUTH, self.sign("guest"), self.verify, lambda: True)

    def journal(self, order, i):
        role = ROLES[i]
        return OwnerJournal(
            self.base / (role + ".sqlite"),
            order.owners[i],
            self.sign(role),
            self.verify,
            lambda owner: owner == order.owners[i],
        )

    def note(self, lane, text):
        self.events.append([lane, text])

    def commit(self, order, i, cmd, t):
        record = self.journal(order, i).process(order, cmd, t)
        self.note(ROLES[i], f"{order.op} · {record['receipt']['disposition']} · durable owner reply")
        return record

    def deliver_payment(self, broker, op, record):
        """The simulated outage delays replies for both generations."""
        if self.data["outage"]:
            self.note("EVIDENCE", f"{op} · payment reply held · exposure retained")
            return
        before = broker.remaining
        state = broker.receive(op, record)
        self.note("EVIDENCE", f"{record['receipt']['disposition']} received · {op} {state}")
        self.note("BUDGET", f"Applied {broker.remaining - before:+} credits")

    def compete(self, free):
        barrier = Barrier(2)

        def attempt(letter):
            client = self.broker()
            barrier.wait(timeout=10)
            try:
                client.reserve(
                    booking(letter, 0 if free else 7),
                    "stay",
                    AUTH,
                    7,
                    predecessor="A",
                    generation=1,
                    review_at=120,
                    remaining_need=consent,
                )
            except Refused:
                return False
            return True

        with ThreadPoolExecutor(2) as threads:
            results = list(threads.map(attempt, "BC"))
        if sum(results) > 1:
            raise RuntimeError("exclusive choice violation")
        for letter, admitted in zip("BC", results, strict=True):
            self.note(
                "AGENTS", f"{letter} · " + ("committed with dispatch intent" if admitted else "blocked")
            )
            if admitted:
                self.data["winner"] = letter
                self.data["price"] = 0 if free else 7
                self.note("CHOICE", f"Generation 2 · stay {letter}")

    def perform(self, action):
        b, d = self.broker(), self.data
        if action == "outage":
            d["outage"] = not d["outage"]
            self.note("EVIDENCE", "Payment channel paused" if d["outage"] else "Payment channel restored")
        elif action == "restart":
            self.note("EVIDENCE", "Reopened owner and broker journals in a new process")
        elif action == "start" and "original" not in d:
            b.reserve(self.a, "stay", AUTH, 1, review_at=120)
            d["original"] = b.execute("A", AUTH, 2)
            self.note("CHOICE", "Generation 1 · A committed and sent · acknowledgement lost")
            d["void"] = b.close("A", "stop", lambda *_: True)
            for i in (0, 1):
                b.receive("A", self.commit(self.a, i, d["void"], 3))
            self.note("EVIDENCE", "Order and inventory received · payment missing")
        elif "original" not in d:
            raise ValueError("Start the booking first")
        elif action in {"capture", "void", "race"}:
            cmds = [d["original"], d["void"]]
            if action == "race":
                clients = [self.journal(self.a, 2) for _ in cmds]
                barrier = Barrier(2)

                def send(i):
                    barrier.wait(timeout=10)
                    return clients[i].process(self.a, cmds[i], 4)

                with ThreadPoolExecutor(2) as threads:
                    replies = list(threads.map(send, range(2)))
                # A retried capture returns the original v1 decision. A void
                # arriving for the first time after a refund sees v2. Accept
                # only the exact signed replies from this payment's history.
                original = d.get("terminal", replies[0])
                if original not in replies or any(
                    reply != original and reply != d.get("refund") for reply in replies
                ):
                    raise RuntimeError("contradictory payment winners")
                d["terminal"] = original
                outcomes = [r["receipt"]["disposition"] for r in replies]
                self.note("PAYMENT", f"Capture reply · {outcomes[0]} · void reply · {outcomes[1]}")
            else:
                result = self.commit(self.a, 2, cmds[int(action == "void")], 4)
                d.setdefault("terminal", result)
            self.note("EVIDENCE", "Original payment reply held for delivery or replay")
        elif action in {"deliver", "remedy"}:
            self.deliver_payment(b, "A", d["terminal" if action == "deliver" else "refund"])
        elif action == "replacement":
            self.deliver_payment(b, d["winner"], d["replacement"])
        elif action in {"refund6", "refund8"} and "refund" not in d:
            if b.status("A", 5)["outcomes"][2]["observed"] != "EFFECT_FINAL":
                raise ValueError("Deliver the confirmed charge first")
            cmd = b.close("A", "remedy", lambda *_: True, refund=int(action[-1]))
            d["refund"] = self.commit(self.a, 2, cmd, 6)
            self.note("EVIDENCE", "Final remedy awaiting delivery · no budget release yet")
        elif action in {"agents", "free"} and "winner" not in d:
            self.compete(action == "free")
        elif action == "dispatch" and not d.get("sent"):
            order = booking(d["winner"], d["price"])
            dispatch = b.execute(order.op, AUTH, 8, remaining_need=consent)
            self.note("CHOICE", f"{order.op} · dispatch authorized and sent")
            for i in (0, 1):
                b.receive(order.op, self.commit(order, i, dispatch, 9))
            d["replacement"] = self.commit(order, 2, dispatch, 9)
            d["sent"] = True
            self.deliver_payment(b, order.op, d["replacement"])
        elif action != "inspect":
            raise ValueError("That step is unavailable")
        if action != "inspect":
            self.note("BUDGET", f"{b.remaining} of 100 available")

    def run(self, action):
        error = ""
        try:
            self.perform(action)
        except (Refused, ValueError, KeyError):
            error = "Action unavailable. Check the outstanding evidence and current generation."
        tmp = self.state.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data))
        tmp.replace(self.state)
        d, b = self.data, self.broker()
        view = b.status("A", 11) if "original" in d else {}
        payment = view.get("outcomes", [{}, {}, {}])[2]
        replacement = b.status(d["winner"], 11) if "winner" in d else None
        # No envelopes, principal, owner keys, operation IDs, or private choice in the return value.
        return dict(
            events=self.events,
            available=b.remaining,
            generation=2 if "winner" in d else int(bool(view)),
            error=error,
            outage=d["outage"],
            status=view.get("status", "READY"),
            observed=payment.get("observed", "UNKNOWN"),
            gross=payment.get("gross") or 0,
            refund=payment.get("refund") or 0,
            winner=d.get("winner"),
            sent=d.get("sent", False),
            replacement_observed=replacement["outcomes"][2]["observed"] if replacement else None,
            pending="refund" in d and payment.get("observed") != "EFFECT_REVERSED",
            held="terminal" in d,
        )


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(Exercise(sys.argv[1]).run(sys.argv[2])))

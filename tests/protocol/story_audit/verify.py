"""Offline evidence checks for the three signed bookings and the Nomad transfer.

The six disposable drills have no place in the booking ledger. No application
fixtures, browser assertions or reported balances are taken as proof of payment.
"""

from __future__ import annotations

import base64
import json
import sys
import traceback
from collections import Counter
from pathlib import Path

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.runtime.bundle_checks import verify_bundle
from wwaa_services.bootstrap.genesis import HoldRulesError, validate_genesis
from wwaa_services.ledger_node.sequencer.translation import derive_caller_tx_id
from wwaa_verify2.bundle import verify_bundle as verify_independent

from tests.protocol.act1_audit.verify import AuditFailure, replay_chain, require

GOLDEN = Path(__file__).resolve().parents[2] / "fixtures/contract/golden_numbers.json"


def record_id(kind, body):
    return digest_text(record_digest(kind, body))


def only(items, detail):
    values = list(items)
    require(len(values) == 1, detail)
    return values[0]


def compare_state(journal, ledger):
    """The replayed hold, lien and budget anchors must also be on disk."""
    for table, key in (("holds", "hold_id"), ("budgets", "authority_id"), ("bonds", "bond_account")):
        replayed = [list(row) for row in journal.connection.execute(f"SELECT * FROM {table} ORDER BY {key}")]
        require(replayed == ledger[table], f"persisted {table} differ from replay")


def check_budget(budget, expected_spent):
    require(budget is not None and budget.in_flight == 0 and budget.cap == 600_000_000
            and budget.spent == expected_spent, "unexpected final booking budget")


def check_effects(operation, epoch, **expected):
    actual = json.loads(operation.result_json)["effects"]
    require(operation.ledger_epoch == epoch, "unexpected transaction epoch")
    for field, amount in expected.items():
        require(actual.get(field) == amount, f"unexpected booking effect {field}")


def check_credit(tx, account, expected):
    credits = [int(p["amount"]) for p in tx["postings"]
               if p["direction"] == "CREDIT" and p["account_ref"] == account]
    require(credits == [expected], f"unexpected {account} credit")


def check_recipients(envelopes):
    """Check the signed grants independently of the choices shown in the apps."""
    routes = Counter()
    for envelope in envelopes:
        if envelope["type"] != "auth.mandate":
            continue
        grant = envelope["payload"]
        recipient = grant["audience"]
        require(grant["recipient_rules"] == [recipient], "mandate must name only its intended recipient")
        route = (grant["principal_id"], recipient)
        routes[route] += 1
        if route == ("alex", "maya"):
            limits = grant["per_asset_limits"]
            require(grant["allowed_actions"] == ["PUBLISH"] and grant["purpose_rules"] == ["rights:consult"]
                    and grant["data_scope"] == ["app:opaque_terms"] and not grant["fee_limits"]
                    and len(limits) == 1 and limits[0]["max_amount"] == "0",
                    "unexpected verifier permissions")
    require(routes == {("alex", "sam"): 1, ("sam", "alex"): 4, ("maya", "alex"): 1, ("alex", "maya"): 1},
            "unexpected mandate recipients in the story")


def check_bookings(journal, index, envelopes, golden):
    """Identify each hold from the signed original operation, never its position in a UI."""
    payments = [e for e in envelopes if e["type"] == "terms"]
    require(len(payments) == 3, "expected three signed payments")
    counts = Counter(tx["op"] for _, tx in index if tx["op"].startswith("HOLD_"))
    require(counts == {"HOLD_OPEN": 4, "HOLD_SETTLE": 3, "HOLD_RELEASE": 1,
                       "HOLD_FREEZE_SLICE": 1, "HOLD_DISPOSE": 1}, "unexpected hold history")
    by_id = {tx["tx_id"]: tx for _, tx in index}
    anchors = set()

    def terminal(hold, kind, epoch, **effects):
        tx = only((row for _, row in index if row["op"] == kind and any(
            p["account_ref"] == hold.hold_account and p["direction"] == "DEBIT" for p in row["postings"]
        )), f"expected one {kind} for the original hold")
        check_effects(journal.operation(tx["tx_id"]), epoch, **effects)
        return tx

    for number, (env, opened) in enumerate(zip(payments, (0, 96, 168), strict=True), 1):
        gold = golden[f"act{number}"]
        ctx = env["att"][0]["ctx"]
        md = ctx["mandate_digest"]
        require(ctx["account_id"] == "sam" and md not in anchors, "payment signer or mandate substitution")
        anchors.add(md)
        check_budget(journal.budget_for("sam", md), gold["payer_net_cost"])
        lines = env["payload"]["holds"]
        require(len(lines) == (2 if number == 1 else 1), "unexpected number of signed hold lines")
        for line in lines:
            hid = line["hold_id"]
            hold = journal.hold(hid)
            require(hold and hold.opened_epoch == opened and hold.booked == 0 and hold.status != "open"
                    and hold.term_cid == record_id("terms", env["payload"])
                    and hold.dispatch_digest == record_id("wwap.envelope", env)
                    and hold.budget_authority_id == "sam:" + md, "unbound hold or budget")
            tx_id = derive_caller_tx_id("sam", "hold_open", ctx["operation_id"], hid)
            require(tx_id in by_id and by_id[tx_id]["op"] == "HOLD_OPEN", "missing original opening transaction")
            g = gold
            if number == 1:
                g = gold["secondary" if line.get("default_action") == "release" else "primary"]
            require(int(line["amount"]) == g["principal"], "signed principal differs from golden amount")
            check_effects(journal.operation(tx_id), opened, locked=g["locked"], carry=g["carry"], lien=g["lien"])
            if number == 1 and g is gold["secondary"]:
                tx = terminal(hold, "HOLD_RELEASE", g["terminal_epoch"], payer_amount=g["payer_returned"],
                              hold_decay=g["hold_decay"], bond_release=g["bond_release"])
                check_credit(tx, "spendable:sam", g["payer_returned"])
            elif number < 3:
                tx = terminal(hold, "HOLD_SETTLE", opened + g["terminal_epoch"], payee_amount=g["payee_amount"],
                              payer_amount=g["payer_rebate"], hold_decay=g["hold_decay"], bond_release=g["bond_release"])
                check_credit(tx, "spendable:alex", g.get("base_payee_amount", g["payee_amount"]))
                check_credit(tx, "spendable:sam", g["payer_rebate"])
                if number == 2:
                    for account, field in (("spendable:maya", "publisher_amount"), ("spendable:acoustic-lab", "upstream_first"),
                                           ("spendable:hvac-coop", "upstream_second"), ("commons:reserve", "commons_net")):
                        check_credit(tx, account, g[field])
            else:
                tx = terminal(hold, "HOLD_SETTLE", opened + g["settle_epoch"], payee_amount=g["settle_payee"],
                              hold_decay=g["settle_decay"])
                check_credit(tx, "spendable:alex", g["settle_payee"])
                tx = terminal(hold, "HOLD_DISPOSE", opened + g["disposition_epoch"], payer_amount=g["payer_returned"],
                              hold_decay=g["disposition_decay"], bond_release=g["lien_live_at_disposition"])
                check_credit(tx, "spendable:sam", g["payer_returned"])
    payer_budgets = {b.authority_id for b in journal.budgets() if b.authority_id.startswith("sam:")}
    require(payer_budgets == {"sam:" + md for md in anchors}, "expected three original budget anchors")
    return payments


def check_reconciliation(node, original):
    operation = original["att"][0]["ctx"]["operation_id"]
    cid = record_id("terms", original["payload"])
    current, first, term, stage, invoked, reconciled, raw = only(node["operations"], "expected one imported operation")
    require(node["recovered"] == [[operation]] and current == first == operation and cid == term
            and stage in {"CONFIRMED", "SETTLED"}
            and invoked == 0 and reconciled == 1 and dumps(original).decode() == raw,
            "Nomad did not reconcile the original payment without signing")


def check_transfer(data, genesis, meta, index, envelopes, original, g):
    encoded, = only(data["sam-node"]["exports"], "expected a single transfer export")
    bundle = loads_strict(base64.b64decode(encoded, validate=True), reject_noncanonical=True, max_bytes=16 * 1024 * 1024)
    ledger = data["ledger-sequencer"]
    primary = verify_bundle(bundle, genesis)
    second = verify_independent(bundle, json.loads(ledger["genesis"]))
    reports = only(data["nomad-node"]["reports"], "expected one completed import")
    require(dumps(primary) == dumps(second) and len(reports) == 2
            and all(dumps(json.loads(r)) == dumps(primary) for r in reports), "transfer reports disagree")
    chain, summary, _, mandate, rebind, _, dispatch = bundle["items"]
    freeze_height, freeze = only(((h, tx) for h, tx in index if tx["op"] == "HOLD_FREEZE_SLICE"),
                                 "missing freeze checkpoint")
    require(not freeze["postings"] and int(summary["watermark"]) == freeze_height
            and chain[-1]["body_digest"] == ledger["blocks"][freeze_height][1]
            and int(chain[-1]["body"]["epoch"]) == 168 + g["freeze_epoch"], "invalid dispute watermark")
    hold_id = original["payload"]["holds"][0]["hold_id"]
    operation = original["att"][0]["ctx"]["operation_id"]
    require(data["nomad-node"]["holds"] == [[hold_id, record_id("terms", original["payload"]), operation,
                                            168, str(g["locked"])]], "Nomad hold or carry anchor mismatch")
    require(dispatch == original and summary["holds"][0]["hold_id"] == hold_id
            and int(summary["frozen_slices"][0]["amount"]) == g["frozen_slice"]
            and int(summary["liabilities"][0]["amount"]) == g["live_at_freeze"], "wrong transfer hold or frozen slice")
    require(primary["writer_fence"] == meta.writer_fences["sam"]
            and rebind["body"]["new_delegate_key_id"] == genesis.runtimes["nomad"].delegate_key_id,
            "transferred writer does not match the ledger")
    budget = summary["budget_state"]
    require(int(budget["held_amount"]) == g["locked"] and int(budget["spent_amount"]) == 0
            and int(budget["remaining_amount"]) == 600_000_000 - g["locked"]
            and budget["budget_authority_id"] == mandate["body"]["budget_authority_id"],
            "unexpected carried budget")
    replacement = only((e["payload"] for e in envelopes if e["type"] == "auth.mandate"
                        and e["payload"]["principal_id"] == "sam"
                        and e["payload"]["budget_authority_id"] == budget["budget_authority_id"]
                        and e["payload"] != mandate["body"]), "missing continuation mandate")
    require(set(replacement["allowed_actions"]) == {"OBSERVE", "DISPUTE_SUBMIT"},
            "unexpected transfer permissions")
    check_reconciliation(data["nomad-node"], original)


def audit(data):
    ledger = data["ledger-sequencer"]
    genesis = validate_genesis(ledger["genesis"].encode())
    require(genesis.validators.signing_profile is SigningProfile.PRODUCTION_128S
            and genesis.validators.threshold == 2 and len(genesis.validators.members) == 3,
            "expected three production validators and threshold two")
    golden = json.loads(GOLDEN.read_bytes())

    def history(journal, meta, index, envelopes):
        compare_state(journal, ledger)
        require(journal.clock() == 248, "unexpected final clock")
        check_recipients(envelopes)
        payments = check_bookings(journal, index, envelopes, golden)
        receipt = only((e["payload"] for e in envelopes if e["type"] == "rights.use_receipt"),
                       "expected one signed use receipt")
        require(meta.used_utilization_events == {receipt["utilization_event_digest"]},
                "the consultation was not charged exactly once")
        check_transfer(data, genesis, meta, index, envelopes, payments[-1], golden["act3"])

    votes, _ = replay_chain(data, genesis, Counter(), history)
    return (f"Story audit PASS – {len(ledger['blocks'])} booking checkpoints, {votes} validator votes, "
            f"{len(ledger['transactions'])} transactions and {len(ledger['postings'])} postings. "
            "All three bookings, signed ledger inputs, recipient scopes, royalty credits, budget anchors, "
            "dual import reports and original payment reconciliation verified. Drill fixtures excluded.")


if __name__ == "__main__":
    try:
        print(audit(json.load(sys.stdin)))
    except AuditFailure as exc:
        sys.exit(f"Story audit failed – {exc}")
    except HoldRulesError as exc:
        # Not a sign of tampering, and the text holds no evidence data.
        sys.exit(f"Story audit failed – {exc}")
    except Exception as exc:
        # Never echo a payload, signature, traceback or log.
        frame = [f for f in traceback.extract_tb(exc.__traceback__) if f.filename.endswith("verify.py")][-1]
        sys.exit(f"Story audit failed – invalid or missing evidence ({type(exc).__name__} in {frame.name} at line {frame.lineno})")

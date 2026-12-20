"""Reject altered booking evidence even when the individual totals look plausible."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from wwaa_core.canonical import dumps
from wwaa_ledger.journal import Journal

from tests.protocol.act1_audit import collect
from tests.protocol.story_audit import verify
from tools import act1_audit, story_audit


def test_each_signed_mandate_has_one_peer_and_consultation_cannot_spend():
    def grant(owner, peer, **scope):
        return {"type": "auth.mandate", "payload": {
            "principal_id": owner, "audience": peer, "recipient_rules": [peer], **scope,
        }}

    verifier = grant("alex", "maya", allowed_actions=["PUBLISH"], purpose_rules=["rights:consult"],
                     data_scope=["app:opaque_terms"], per_asset_limits=[{"max_amount": "0"}], fee_limits=[])
    ordinary = [grant("alex", "sam"), grant("maya", "alex"), *(grant("sam", "alex") for _ in range(4))]
    verify.check_recipients([*ordinary, verifier])
    for change in (
        {"recipient_rules": ["sam", "maya"]}, {"audience": "sam"},
        {"per_asset_limits": [{"max_amount": "1"}]}, {"allowed_actions": ["PUBLISH", "OBSERVE"]},
        {"purpose_rules": ["app:draft"]}, {"fee_limits": [{"max_amount": "1"}]},
    ):
        altered = {**verifier, "payload": {**verifier["payload"], **change}}
        with pytest.raises(verify.AuditFailure):
            verify.check_recipients([*ordinary, altered])
    with pytest.raises(verify.AuditFailure):
        verify.check_recipients(ordinary)


def test_holds_bonds_and_budget_rows_must_match():
    with closing(Journal.open()) as journal:
        journal.register_budget("sam", "digest", "fixture", 600_000_000)
        ledger = {"holds": [], "bonds": [], "budgets": [["sam:digest", "fixture", 600_000_000, 0, 0, 0, 0, 0, 0]]}
        verify.compare_state(journal, ledger)
        for table in ledger:
            with pytest.raises(verify.AuditFailure, match=table):
                verify.compare_state(journal, {**ledger, table: [*ledger[table], ["extra"]]})


def test_budget_must_be_spent_and_closed_once():
    amount = json.loads(verify.GOLDEN.read_bytes())["act3"]["payer_net_cost"]
    budget = dict(cap=600_000_000, spent=amount, in_flight=0)
    verify.check_budget(SimpleNamespace(**budget), amount)
    for change in ({"spent": 0}, {"in_flight": 1}, {"cap": 700_000_000}):
        with pytest.raises(verify.AuditFailure, match="budget"):
            verify.check_budget(SimpleNamespace(**{**budget, **change}), amount)


def test_postings_and_times_are_exact():
    g = json.loads(verify.GOLDEN.read_bytes())["act2"]
    result = json.dumps({"effects": {"payer_amount": g["payer_rebate"]}})
    op = SimpleNamespace(ledger_epoch=168, result_json=result)
    verify.check_effects(op, 168, payer_amount=g["payer_rebate"])
    with pytest.raises(verify.AuditFailure, match="effect"):
        verify.check_effects(op, 168, payer_amount=g["payer_rebate"] + 1)
    with pytest.raises(verify.AuditFailure, match="epoch"):
        verify.check_effects(op, 169, payer_amount=g["payer_rebate"])
    credit = {"amount": str(g["publisher_amount"]), "direction": "CREDIT", "account_ref": "spendable:maya"}
    verify.check_credit({"postings": [credit]}, "spendable:maya", g["publisher_amount"])
    for bad in ([], [credit, credit], [{**credit, "direction": "DEBIT"}], [{**credit, "amount": "1"}]):
        with pytest.raises(verify.AuditFailure, match="credit"):
            verify.check_credit({"postings": bad}, "spendable:maya", g["publisher_amount"])


def test_transfer_reuses_payment_and_never_resigns(monkeypatch):
    monkeypatch.setattr(verify, "record_id", lambda kind, body: "cid")
    original = {"att": [{"ctx": {"operation_id": "op"}}], "payload": {}}
    row = ["op", "op", "cid", "CONFIRMED", 0, 1, dumps(original).decode()]
    node = {"operations": [row], "recovered": [["op"]]}
    verify.check_reconciliation(node, original)
    for i, replacement in enumerate(("new", "other", "bad", "UNKNOWN", 1, 0, "{}")):
        changed = row[:]
        changed[i] = replacement
        with pytest.raises(verify.AuditFailure, match="reconcile"):
            verify.check_reconciliation({**node, "operations": [changed]}, original)
    with pytest.raises(verify.AuditFailure, match="one imported"):
        verify.check_reconciliation({**node, "operations": [row, row]}, original)
    with pytest.raises(verify.AuditFailure, match="reconcile"):
        verify.check_reconciliation({**node, "recovered": [["op"], ["op"]]}, original)


def test_story_verifier_is_offline_and_does_not_mask_failure(monkeypatch):
    monkeypatch.setenv("WWAA_RUN_PROJECT", "wwaa-poc")

    def snapshot(project, *, story):
        assert project == "wwaa-poc" and story is True
        return {"private": "evidence-only-on-stdin"}

    def docker(args, **kwargs):
        assert args[args.index("--network") + 1] == "none" and "--read-only" in args
        assert args[-1] == "tests.protocol.story_audit.verify"
        assert all(args[i + 1].endswith(":ro") for i, arg in enumerate(args) if arg == "-v")
        assert b"evidence-only-on-stdin" in kwargs["input"] and "evidence-only-on-stdin" not in " ".join(args)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(act1_audit, "snapshot", snapshot)
    monkeypatch.setattr(act1_audit.subprocess, "run", docker)
    assert story_audit.main() == 1


def test_stopped_reader_requires_retirement_and_only_mounts_data(monkeypatch):
    project = "wwaa-act1-story-0123456789ab"
    volume = project + "_sam-node-data"
    services = sorted(set(act1_audit.STORY_SOURCES) | act1_audit.RETIRED)
    ids = {name: f"{i:064x}" for i, name in enumerate(services, 1)}
    states = {s: "exited" if s in act1_audit.RETIRED else "running" for s in services}
    expected = f"exited 0 volume {volume}"

    def docker(args, **kwargs):
        if args[1] == "inspect":
            assert args[-1] == ids["sam-node"]
            return SimpleNamespace(stdout=expected)
        assert "--all" in args and f"label=com.docker.compose.project={project}" in args
        return SimpleNamespace(stdout="".join(f"{ids[s]} {s} {states[s]}\n" for s in services))

    monkeypatch.setattr(act1_audit.subprocess, "run", docker)
    assert act1_audit.containers(project, story=True) == ids
    for name in act1_audit.RETIRED:
        states[name] = "running"
        with pytest.raises(act1_audit.AuditError, match="container state"):
            act1_audit.containers(project, story=True)
        states[name] = "exited"
    args = act1_audit.stopped_reader(project, ids["sam-node"])
    assert args[args.index("--network") + 1] == "none" and "--read-only" in args
    assert args[args.index("--user") + 1] == "10002:10002"
    assert args[args.index("--mount") + 1] == (
        f"type=volume,src={volume},dst=/var/lib/wwaa/data,readonly,volume-nocopy"
    )
    for invalid_state in (f"exited 1 volume {volume}", f"running 0 volume {volume}", "exited 0 volume other"):
        expected = invalid_state
        with pytest.raises(act1_audit.AuditError, match="original data"):
            act1_audit.stopped_reader(project, ids["sam-node"])


def test_reader_includes_uncheckpointed_export_and_never_modifies_source(monkeypatch, tmp_path):
    # Simulate a stopped service with a final committed row in its WAL file.
    with closing(sqlite3.connect(tmp_path / "node.sqlite")) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE bundles(bundle_b64 TEXT, direction TEXT, status TEXT)")
        db.execute("INSERT INTO bundles VALUES ('dGVzdA==','EXPORT','READY')")
        db.execute("INSERT INTO bundles VALUES ('other','IMPORT','IMPORTED')")
        db.commit()
        before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
        assert before["node.sqlite-wal"]
        monkeypatch.setattr(collect, "Path", lambda p: tmp_path if p == "/var/lib/wwaa/data" else Path(p))
        assert collect.collect("sam-node", story=True) == {"exports": [["dGVzdA=="]]}
        assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}

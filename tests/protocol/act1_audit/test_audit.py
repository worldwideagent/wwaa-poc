"""Tamper checks for the offline Act 1 verifier and its host-side reader."""

import copy
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.merkle import hash_leaf
from wwaa_core.types import record_digest
from wwaa_ledger.checkpoint import canonical_leaf_bytes, verify_checkpoint
from wwaa_ledger.journal import Journal
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp
from wwaa_services.ledger_node.sequencer.translation import build_wire_tx

from tests.protocol.act1_audit import verify
from tools import act1_audit


def test_public_votes_and_extra_rejected_vote():
    path = Path(__file__).resolve().parents[1] / "chain/fixtures/golden_chain_128s.json"
    chain = json.loads(path.read_bytes())
    blocks = chain["blocks"]
    members, votes = {}, {}
    for height, block in enumerate(blocks):
        for vote in block["signatures"]:
            sig = vote["signature"]
            name = sig["ctx"]["account_id"]
            members[name] = SimpleNamespace(validator_id=name, key_id=sig["key_id"])
            votes.setdefault(name, []).append([height, block["body_digest"], json.dumps(vote)])
    anchors = SimpleNamespace(
        validators=SimpleNamespace(validator_set=chain["validator_set"], members=members.values()),
        ledger=SimpleNamespace(execution_domain_digest=chain["execution_domain_digest"]),
        validator_keys_by_id=lambda: chain["key_records"],
    )
    sizes = Counter()
    assert verify.verify_votes(votes, anchors, blocks, sizes) == 6
    assert sizes == {("slh-dsa-shake-128s", 7856): 6}

    # A third vote from the wrong height still leaves a quorum of two. An
    # audit of every signature must reject it even though the block is final.
    blocks[0]["signatures"].append(copy.deepcopy(blocks[1]["signatures"][-1]))
    result = verify_checkpoint(
        blocks[0], validator_set=chain["validator_set"], key_records=chain["key_records"],
        expected_execution_domain_digest=chain["execution_domain_digest"],
    )
    assert result.valid and result.quorum.rejected
    with pytest.raises(verify.AuditFailure, match="attached vote"):
        verify.verify_votes(votes, anchors, blocks, Counter())
    blocks[0]["signatures"].pop()
    vote = json.loads(votes["validator-1"][0][2])
    signature = bytearray.fromhex(vote["signature"]["sig"])
    signature[0] ^= 1
    vote["signature"]["sig"] = signature.hex()
    votes["validator-1"][0][2] = json.dumps(vote)
    with pytest.raises(verify.AuditFailure, match="invalid validator vote"):
        verify.verify_votes(votes, anchors, blocks, Counter())


def test_journal_snapshot_matches_every_projection():
    kind = PAYLOAD_TYPE[LedgerOp.ISSUE_FIXTURE]
    payload = {
        "schema": f"wwaa-poc/{kind}/1", "asset_id": FIXTURE_ASSET_ID, "exponent": FIXTURE_ASSET_EXPONENT,
        "beneficiary_account": "spendable:payer-1", "amount": "50",
    }
    header = {
        "schema": "wwaa-poc/ledger.transaction/1", "tx_id": "issue-1", "op": "ISSUE_FIXTURE",
        "idem_key": "issue-1", "principal_id": "principal-1", "payload_digest": digest_text(record_digest(kind, payload)),
        "reversal_of": None, "decision_ref": None, "postings": [],
    }
    with Journal.open() as journal:
        tx = build_wire_tx(header, journal.apply(header, payload))
        ledger = {
            "epoch": [[0]],
            "index": [[1, "issue-1", digest_text(record_digest("ledger.transaction", tx)),
                       digest_text(hash_leaf(canonical_leaf_bytes(tx))), 0, 0, 0, "ISSUE_FIXTURE", json.dumps(tx)]],
        }
        for table, order in (("transactions", "rowid"), ("postings", "tx_id,ordinal"), ("accounts", "account_ref")):
            ledger[table] = [list(r) for r in journal.connection.execute(f"SELECT * FROM {table} ORDER BY {order}")]
        verify.check_rows(journal, ledger, [(0, tx)])
        for table in ("transactions", "postings", "index", "accounts", "epoch"):
            damaged = copy.deepcopy(ledger)
            damaged[table].pop()
            with pytest.raises(verify.AuditFailure):
                verify.check_rows(journal, damaged, [(0, tx)])
        ledger["postings"][0][-1] += 1
        with pytest.raises(verify.AuditFailure, match="postings"):
            verify.check_rows(journal, ledger, [(0, tx)])


def test_opened_sealed_delivery_must_match_verified_dispatch():
    op = "operation-" + "1" * 32
    env = {
        "att": [{"ctx": {"account_id": "alex", "audience": "sam", "operation_id": op}}],
        "payload": {"sender_authority_id": "alex", "recipient_authority_id": "sam",
                    "order_ref": "terms", "ciphertext": "abc"},
    }
    record = [f"sealed-{op[:24]}", op, "terms", "alex", "sam", dumps(env).decode(), 1]
    verify.check_delivery([env], [record])
    for records in ([], [record, record], [[*record[:-1], 0]],
                    [[*record[:-2], record[-2].replace("abc", "def"), 1]]):
        with pytest.raises(verify.AuditFailure, match="opened sealed delivery"):
            verify.check_delivery([env], records)
    with pytest.raises(verify.AuditFailure, match="one signed"):
        verify.check_delivery([], [record])
    env["payload"]["recipient_authority_id"] = "maya"
    with pytest.raises(verify.AuditFailure, match="principals"):
        verify.check_delivery([env], [record])


def test_lost_ack_is_a_single_signed_allow():
    lost = ["op", "intent", "INDETERMINATE", "UNKNOWN", '["EFFECT_UNKNOWN"]', 1]
    assert verify.allowed_flow([lost]) == {("op", "intent"): 1}
    with pytest.raises(verify.AuditFailure, match="without ALLOW"):
        verify.allowed_flow([["op", "intent", "DENY", "DENIED", "[]", 1]])


def test_log_inventory_rejects_tamper_and_truncation():
    entry = {
        "seq": 1, "prev_digest": None, "op": "SIGN_WWAP_ENVELOPE", "result": "SIGNED",
        "action_intent_digest": "intent", "mandate_digest": "mandate", "payload_digest": "payload",
        "account_id": "actor", "key_id": "key",
    }
    entry["entry_digest"] = digest_text(digest(verify.AUDIT_DOMAIN_TAG, dumps(entry)))
    record = ("SIGN_WWAP_ENVELOPE", "actor", "key", "payload", "intent")
    line = dumps(entry).decode() + "\n"
    verify.check_log(line, [record], {"mandate"})
    for altered in ("", line + line, line.replace("actor", "other")):
        with pytest.raises(verify.AuditFailure):
            verify.check_log(altered, [record], {"mandate"})
    with pytest.raises(verify.AuditFailure, match="mandate binding"):
        verify.check_log(line, [record], {"other"})


@pytest.mark.parametrize("project", ["", "-a", "unrelated", "demo;touch"])
def test_invalid_project_is_rejected_before_docker(project):
    with pytest.raises(act1_audit.AuditError, match="WWAA_RUN_PROJECT"):
        act1_audit.containers(project)


def test_duplicate_service_refused(monkeypatch):
    project = "wwaa-act1-demo-0123456789ab"

    def docker(args, **kwargs):
        assert f"label=com.docker.compose.project={project}" in args
        return SimpleNamespace(stdout=(("a" * 64) + " sam-node\n") * 2)

    monkeypatch.setattr(act1_audit.subprocess, "run", docker)
    with pytest.raises(act1_audit.AuditError, match="ambiguous"):
        act1_audit.containers(project)


def test_unstable_snapshot_refused(monkeypatch):
    monkeypatch.setattr(act1_audit, "SERVICES", ("sam-node",))
    monkeypatch.setattr(act1_audit, "containers", lambda project: {"sam-node": "a" * 64})
    samples = iter([b"[1]", b"[1,2]"])

    def docker(args, **kwargs):
        assert args[:4] == ["docker", "exec", "-i", "a" * 64]
        assert args[-1] == "sam-node" and b"mode=ro" in kwargs["input"]
        return SimpleNamespace(returncode=0, stdout=next(samples))

    monkeypatch.setattr(act1_audit.subprocess, "run", docker)
    with pytest.raises(act1_audit.AuditError, match="changed during collection"):
        act1_audit.snapshot("wwaa-poc")


def test_evidence_only_sent_to_offline_verifier_on_stdin(monkeypatch):
    def docker(args, **kwargs):
        assert args[args.index("--network") + 1] == "none" and "--read-only" in args
        mounts = [args[n + 1] for n, flag in enumerate(args) if flag == "-v"]
        assert len(mounts) == 2 and all(path.endswith(":ro") for path in mounts)
        assert "example-evidence" not in " ".join(args)
        assert json.loads(kwargs["input"]) == {"example-evidence": 1}
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(act1_audit.subprocess, "run", docker)
    assert act1_audit.verify({"example-evidence": 1}) == 1


@pytest.mark.parametrize("audit", ["act1_audit", "story_audit"])
def test_history_under_other_hold_rules_is_named_and_not_called_tampering(audit):
    ledger = {"alpha_q": "1"}
    keys = ("accounts", "demo_flags", "demo_only", "initial_acceptances", "initial_bond_terms",
            "initial_ledger_ops", "peers", "runtimes", "validators")
    genesis = {**dict.fromkeys(keys), "demo_only": True, "ledger": ledger, "protocol_id": "wwaa-poc",
               "schema": "wwaa-poc/genesis/1", "version": 1}
    evidence = json.dumps({"ledger-sequencer": {"genesis": dumps(genesis).decode()}})
    run = subprocess.run([sys.executable, "-m", f"tests.protocol.{audit}.verify"], input=evidence,
                         capture_output=True, text=True)
    assert run.returncode == 1
    assert "audit failed – genesis.ledger.hold_rules_version is missing" in run.stderr
    assert "start a new stack with fresh volumes" in run.stderr and "invalid or missing evidence" not in run.stderr

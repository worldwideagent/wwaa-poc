"""Static, stdlib-only reader sent to the selected service's Python stdin."""

import json
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def rows(database, query, *, directory="/var/lib/wwaa/data"):
    with closing(sqlite3.connect(f"file:{directory}/{database}?mode=ro", uri=True)) as conn:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        return [[v.decode() if isinstance(v, bytes) else v for v in row] for row in conn.execute(query)]


def collect(service, *, story=False):
    if service == "ledger-sequencer":
        ledger = {
            "genesis": Path("/etc/wwaa/genesis/genesis.json").read_text(),
            "pending": rows("sequencer_meta.sqlite3", "SELECT sequence FROM pending_proposal"),
            "blocks": rows("sequencer_meta.sqlite3", """
                SELECT sequence,body_digest,checkpoint_json,proposal_json FROM checkpoints ORDER BY sequence"""),
            "index": rows("sequencer_meta.sqlite3", """
                SELECT seq,tx_id,tx_digest,leaf_hash,checkpoint_seq,leaf_index,recorded_epoch,op,tx_json
                FROM journal_index ORDER BY seq"""),
            "transactions": rows("sequencer.sqlite3", """
                SELECT tx_id,op,idem_key,principal_id,payload_digest,reversal_of,decision_ref,ledger_epoch,
                       body_digest,result_json FROM transactions ORDER BY rowid"""),
            "postings": rows("sequencer.sqlite3", """
                SELECT tx_id,ordinal,account_ref,asset_id,exponent,direction,amount
                FROM postings ORDER BY tx_id,ordinal"""),
            "accounts": rows("sequencer.sqlite3", """
                SELECT account_ref,asset_id,exponent,kind,booked,ref_epoch,version
                FROM accounts ORDER BY account_ref"""),
            "epoch": rows("sequencer.sqlite3", "SELECT epoch FROM ledger_clock"),
        }
        if story:
            for table, key in (("holds", "hold_id"), ("budgets", "authority_id"), ("bonds", "bond_account")):
                ledger[table] = rows("sequencer.sqlite3", f"SELECT * FROM {table} ORDER BY {key}")
        return ledger
    if service.startswith("validator-"):
        return rows("validator_votes.sqlite3", "SELECT sequence,body_digest,vote_json FROM votes ORDER BY sequence")
    if service.endswith("-node"):
        if story:
            if service == "sam-node":
                # SQLite can need a writable shared-memory file to read a WAL.
                # Work from a private tmpfs copy of the stopped node's database.
                with TemporaryDirectory(dir="/tmp") as tmp:
                    for name in ("node.sqlite", "node.sqlite-wal"):
                        source = Path("/var/lib/wwaa/data") / name
                        if source.is_symlink():
                            raise ValueError("unexpected database symlink")
                        if source.exists():
                            shutil.copyfile(source, Path(tmp) / name)
                    return {"exports": rows("node.sqlite", """
                        SELECT bundle_b64 FROM bundles WHERE direction='EXPORT' AND status='READY'""", directory=tmp)}
            if service == "nomad-node":
                return {
                    "reports": rows("node.sqlite", """
                        SELECT import_report_json,verify2_report_json FROM bundles
                        WHERE direction='IMPORT' AND status='IMPORTED'"""),
                    "operations": rows("node.sqlite", """
                        SELECT operation_id,original_operation_id,term_cid,stage,signer_invoked,reconciled,
                               dispatched_envelope_jcs FROM operations WHERE action_kind='PAY_HOLD'"""),
                    "recovered": rows("node.sqlite", """
                        SELECT operation_id FROM operation_history
                        WHERE from_stage='UNKNOWN' AND to_stage='CONFIRMED'
                        AND operation_id IN (SELECT operation_id FROM operations WHERE action_kind='PAY_HOLD')"""),
                    "holds": rows("node.sqlite", """
                        SELECT hold_id,term_cid,operation_id,opened_epoch,locked_amount
                        FROM known_holds WHERE payer_account_id='sam' AND payee_account_id='alex'"""),
                }
            raise ValueError("unexpected node")
        return {
            "operations": rows("node.sqlite", """
                SELECT operation_id,action_kind,action_intent_digest,signer_invoked,recorded_epoch,
                       dispatched_envelope_jcs FROM operations ORDER BY rowid"""),
            "approvals": rows("node.sqlite", """
                SELECT signed_record_jcs,signature_jcs FROM approvals WHERE status='APPROVED'"""),
            "mandates": rows("node.sqlite", "SELECT body_jcs,signature_jcs FROM mandates"),
            "observations": rows("node.sqlite", "SELECT statement_jcs,signatures_json FROM observations"),
            "deliveries": rows("node.sqlite", """
                SELECT sealed_id,operation_id,term_cid,sender_authority_id,recipient_authority_id,
                       envelope_jcs,opened FROM sealed_deliveries"""),
            "decisions": rows("spine.sqlite", """
                SELECT body_jcs,signature_jcs,owner_approval_jcs,owner_signature_jcs FROM decisions"""),
            "flow": rows("node.sqlite", """
                SELECT operation_id,action_intent_digest,decision,stage,reason_codes_json,signer_invoked
                FROM flow_log ORDER BY seq"""),
        }
    if service == "cold-device" or service.endswith("-signer"):
        # Dormant signers may never have accepted a connection. Never open a
        # key, socket or token, even if a service supplies a different path.
        name = "cold_audit.jsonl" if service == "cold-device" else "audit.jsonl"
        path = Path("/var/lib/wwaa/keys") / name
        if path.is_symlink():
            raise ValueError("expected a regular audit log")
        return path.read_text() if path.exists() else ""
    raise ValueError("unrecognized service")


if __name__ == "__main__":
    print(json.dumps(collect(sys.argv[1], story=sys.argv[2:] == ["--story"])))

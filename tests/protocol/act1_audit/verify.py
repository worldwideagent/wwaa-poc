"""Offline Act 1 verifier. All evidence is provided on stdin by the host reader."""

from __future__ import annotations

import json
import sys
import traceback
from collections import Counter
from contextlib import closing

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text
from wwaa_core.merkle import hash_leaf
from wwaa_core.spine import KeySnapshot
from wwaa_core.spine._crypto import verify_decision
from wwaa_core.types import record_digest
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.wwap import MemoryNonceStore, verify_envelope
from wwaa_ledger.checkpoint import build_checkpoint, canonical_leaf_bytes, verify_checkpoint
from wwaa_ledger.quorum import SigningProfile, checkpoint_slot_id, verify_validator_vote
from wwaa_services.bootstrap.genesis import HoldRulesError, validate_genesis
from wwaa_services.isolated_signer.daemon.audit import AUDIT_DOMAIN_TAG
from wwaa_services.ledger_node.contract import ValidatorProposalRequest
from wwaa_services.ledger_node.sequencer.translation import (
    ReplicaMetadata,
    open_threadsafe_journal,
    reexecute_proposal_transactions,
    replica_substates,
)


class AuditFailure(Exception):
    """A diagnostic which is safe to print without including any evidence."""


def require(ok, detail):
    if not ok:
        raise AuditFailure(detail)


def measure(sizes, signature):
    """Count a verified signing event once, regardless of stored copies."""
    sizes[signature["alg"], len(bytes.fromhex(signature["sig"]))] += 1


def verify_votes(data, genesis, blocks, sizes):
    """Check all votes, including late votes omitted from a final 2-of-3."""
    keys = genesis.validator_keys_by_id()
    anchors = dict(
        validator_set=genesis.validators.validator_set, key_records=keys,
        expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
    )
    saved = {}
    for member in genesis.validators.members:
        for height, body_digest, raw in data[member.validator_id]:
            require(0 <= height < len(blocks) and raw, "unresolved validator vote")
            block = blocks[height]
            vote = json.loads(raw)
            result = verify_validator_vote(
                vote, body_digest=block["body_digest"], **anchors,
                expected_slot_id=checkpoint_slot_id(block["body"]),
                expected_policy_epoch=block["body"]["epoch"],
            )
            coordinate = (height, member.key_id)
            require(result.valid and result.key_id == member.key_id and coordinate not in saved
                    and body_digest == block["body_digest"], f"invalid validator vote at block {height}")
            saved[coordinate] = vote
            measure(sizes, vote["signature"])
    for height, block in enumerate(blocks):
        result = verify_checkpoint(block, **anchors)
        require(result.valid and result.quorum and not result.quorum.rejected,
                f"invalid checkpoint or attached vote at block {height}")
        for vote in block["signatures"]:
            require(vote == saved.get((height, vote["signature"]["key_id"])),
                    f"unrecorded vote at block {height}")
    return len(saved)


def check_rows(journal, ledger, expected_index):
    """The published index and actual SQLite postings must both match replay."""
    journal.verify()  # checks every transaction per asset/exponent, then account balances
    journal.verify_conservation()
    for table, order in (("transactions", "rowid"), ("postings", "tx_id,ordinal"), ("accounts", "account_ref")):
        replayed = [list(row) for row in journal.connection.execute(f"SELECT * FROM {table} ORDER BY {order}")]
        require(replayed == ledger[table], f"journal {table} differ from replay")
    require(ledger["epoch"] == [[journal.clock()]], "ledger clock differs from replay")
    require(len(ledger["index"]) == len(expected_index), "journal index length mismatch")
    for position, (saved, (height, tx)) in enumerate(zip(ledger["index"], expected_index, strict=True)):
        expected = [
            position + 1, tx["tx_id"], digest_text(record_digest("ledger.transaction", tx)),
            digest_text(hash_leaf(canonical_leaf_bytes(tx))), height, position,
            ledger["transactions"][position][7], tx["op"],
        ]
        require(saved[:-1] == expected and json.loads(saved[-1]) == tx,
                "journal index transaction mismatch")


def replay_chain(data, genesis, sizes, check_history):
    """Replay every block before checking the requested scenario's final state."""
    ledger = data["ledger-sequencer"]
    require(ledger["blocks"] and not ledger["pending"], "missing chain or pending proposal")
    blocks = [json.loads(row[2]) for row in ledger["blocks"]]
    votes = verify_votes(data, genesis, blocks, sizes)
    meta = ReplicaMetadata.from_genesis(genesis)
    domain = genesis.ledger
    previous = None
    index, envelopes = [], []
    with closing(open_threadsafe_journal(ledger_principal=LEDGER_PRINCIPAL)) as journal:
        for height, block in enumerate(blocks):
            seq, declared, _, proposal_json = ledger["blocks"][height]
            archive = json.loads(proposal_json)
            proposal = ValidatorProposalRequest.model_validate(archive)
            require(seq == height and declared == block["body_digest"]
                    and proposal.signing_profile == "production-128s"
                    and proposal.execution_domain_digest == domain.execution_domain_digest,
                    f"checkpoint identity mismatch at block {height}")
            require(height or not proposal.envelopes, "unexpected genesis envelopes")
            prior = meta.history_leaves()
            txs = reexecute_proposal_transactions(
                genesis=genesis, journal=journal, meta=meta, proposal=proposal,
                checkpoint_anchor=previous or domain.genesis_checkpoint_digest,
            )
            journal.verify_conservation()
            rebuilt = build_checkpoint(
                height=height, previous_checkpoint_digest=previous, block_transactions=txs,
                substate_roots=replica_substates(journal, meta), validator_set=genesis.validators.validator_set,
                epoch=journal.clock(), issued_at=journal.clock(), prior_events=prior,
                issuer=domain.issuer, log_namespace=domain.log_namespace, branch_id=domain.branch_id,
                genesis_sequence=0,
            )
            for field in ("body", "body_digest", "tx_root", "compartment_manifest"):
                require(block[field] == getattr(rebuilt, field) == archive[field],
                        f"checkpoint {field} differs from replay at block {height}")
            previous = declared
            # Mirror final delivery (ruling 20 S2) before the next proposal.
            for state in meta.account_policy_states.values():
                state["checkpoint_digest"] = previous
            index.extend((height, tx) for tx in txs)
            envelopes.extend(proposal.envelopes)
        check_rows(journal, ledger, index)
        check_history(journal, meta, index, envelopes)
    return votes, envelopes


def replay(data, genesis, sizes):
    def check_act1(journal, meta, index, envelopes):
        counts = Counter(tx["op"] for _, tx in index)
        require(journal.clock() == 96 and counts["HOLD_OPEN"] == 2 and counts["HOLD_SETTLE"] == 1
                and counts["HOLD_RELEASE"] == 1, "expected one completed Act 1")

    return replay_chain(data, genesis, sizes, check_act1)


def log_entries(raw):
    """Check the original canonical hash chain without opening or creating a log."""
    previous = None
    for index, line in enumerate(raw.splitlines(), 1):
        entry = loads_strict(line.encode(), reject_noncanonical=True)
        require(entry["seq"] == index and entry["prev_digest"] == previous, "audit log sequence mismatch")
        previous = digest_text(digest(AUDIT_DOMAIN_TAG, dumps({k: v for k, v in entry.items() if k != "entry_digest"})))
        require(previous == entry["entry_digest"], "audit log digest mismatch")
        # GET_STATS and KEM_DECAPSULATE also report SIGNED on success. Any
        # other successful call must be backed by verifiable evidence.
        if entry["result"] == "SIGNED" and entry["op"] not in {"GET_PUBLIC", "GET_STATS", "KEM_DECAPSULATE"}:
            yield entry


def receipt(op, block, intent=None):
    ctx = block["ctx"]
    return (op, ctx["account_id"], block["key_id"], ctx["payload_digest"], intent)


def check_log(raw, expected, mandates):
    observed = Counter()
    for item in log_entries(raw):
        intent = item.get("action_intent_digest")
        if item["op"] == "SIGN_WWAP_ENVELOPE":
            require(intent and item["mandate_digest"] in mandates, "missing ALLOW or mandate binding")
        observed[item["op"], item["account_id"], item["key_id"], item["payload_digest"], intent] += 1
    require(observed == Counter(expected), "signature inventory differs from signer audit")


def allowed_flow(rows):
    allowed = Counter()
    for operation, intent, decision, stage, reasons, invoked in rows:
        lost_ack = decision == "INDETERMINATE" and stage == "UNKNOWN" and json.loads(reasons) == ["EFFECT_UNKNOWN"]
        if decision == "ALLOW" or lost_ack:
            require(invoked and intent, "missing signer for ALLOW")
            allowed[operation, intent] += 1
        else:
            require(not invoked, "signer invoked without ALLOW")
    return allowed


def check_delivery(releases, deliveries):
    """Match the recipient's opened ciphertext to the verified signed dispatch."""
    require(len(releases) == 1, "expected one signed sealed delivery")
    env = releases[0]
    ctx, payload = env["att"][0]["ctx"], env["payload"]
    require(ctx["account_id"] == payload["sender_authority_id"] == "alex"
            and ctx["audience"] == payload["recipient_authority_id"] == "sam",
            "unexpected sealed delivery principals")
    op = ctx["operation_id"]
    expected = [f"sealed-{op[:24]}", op, payload["order_ref"], "alex", "sam", dumps(env).decode(), 1]
    require(deliveries == [expected], "opened sealed delivery differs from signed dispatch")


def verify_nodes(data, genesis, envelopes, sizes):
    """Cross-check all local signatures against the authorizing keys and signer logs."""
    domain = genesis.ledger.execution_domain_digest
    meta = ReplicaMetadata.from_genesis(genesis)
    cold = []
    for acceptance in genesis.initial_acceptances:
        signature = acceptance.signature_block
        cold.append(receipt("SIGN_GENESIS_ACCEPTANCE", signature))
        measure(sizes, signature)
    requests = [e for e in envelopes if e["type"] == "auth.mandate"]
    for env in requests:
        cold.append(receipt("SIGN_ROOT_MANDATE", env["att"][0]))
        measure(sizes, env["att"][0])
    check_log(data["cold-device"], cold, set())
    # Replay has already verified both cold-root authorizations. Match every
    # approved copy byte for byte instead of trusting the node's status flag.
    require(Counter(e["payload"]["principal_id"] for e in requests) == Counter(("sam", "alex")),
            "expected both Act 1 mandate registrations")
    signed, decisions, actions = set(), 0, Counter()
    releases = []
    nonces = MemoryNonceStore()
    for name in ("sam", "alex", "maya", "nomad"):
        node = data[f"{name}-node"]
        require(name == "sam" or not node["deliveries"], "unexpected sealed delivery recipient")
        mandates = [e for e in requests if e["payload"]["principal_id"] == name]
        pairs = [[e["payload"], e["att"][0]] for e in mandates]
        for table in ("mandates", "approvals"):
            require([[json.loads(b), json.loads(s)] for b, s in node[table]] == pairs,
                    f"{name} {table} differ from signed registrations")
        records, joins = [], Counter()
        for op, action, intent, invoked, epoch, raw in node["operations"]:
            if not invoked:
                if raw:
                    env = json.loads(raw)
                    require(not env["att"] and env["type"] == "vouch.instruction" and env in envelopes,
                            "unsigned dispatch outside evidence settlement")
                continue
            require(raw and intent, f"{name} missing signed operation")
            env = loads_strict(raw.encode(), reject_noncanonical=True)
            sig, = env["att"]
            ctx = sig["ctx"]
            require(ctx["execution_domain_digest"] == domain and ctx["account_id"] == name,
                    f"{name} signer identity mismatch")
            audience = ctx["audience"]
            if action in {"PAY_HOLD", "OBSERVE", "HOLD_RELEASE"}:
                require(audience == genesis.ledger.issuer, "wrong ledger audience")
            else:
                require(audience in genesis.accounts and audience != name, "wrong peer audience")
            result = verify_envelope(env, snapshot=meta.envelope_snapshot(name), audience=audience,
                                     ledger_epoch=epoch, nonce_store=nonces)
            require(result.envelope and result.operation_id == op, f"{name} invalid operation signature")
            if action == "DELIVER_SEALED" or env["type"] == "access.release":
                require(action == "DELIVER_SEALED" and env["type"] == "access.release",
                        "sealed delivery action mismatch")
                releases.append(env)
            signed.add(dumps(sig))
            measure(sizes, sig)
            actions[name, action] += 1
            records.append(receipt("SIGN_WWAP_ENVELOPE", sig, intent))
            joins[op, intent] += 1
        require(joins == allowed_flow(node["flow"]), f"{name} failed ALLOW to signer join")
        for raw_body, raw_sig, approval, owner_sig in node["decisions"]:
            body, sig = json.loads(raw_body), json.loads(raw_sig)
            require(approval is None and owner_sig is None and not body.get("owner_approval_digest"),
                    "unexpected owner promotion outside Act 1")
            keys = meta.account_keys[name]
            ks = meta.account_keysets[name]
            snapshot = KeySnapshot(ks, keys[ks["adjudicator_key_ids"][0]], keys[ks["cold_root_key_id"]],
                                   domain, f"{name}-node")
            epoch = int(sig["ctx"]["validity_and_fence"]["not_before"])
            verify_decision(body, sig, snapshot, ledger_epoch=epoch)
            measure(sizes, sig)
            records.append(receipt("SIGN_SPINE_DECISION", sig))
            decisions += 1
        check_log(data[f"{name}-signer"], records, {s["ctx"]["payload_digest"] for _, s in pairs})

    check_delivery(releases, data["sam-node"]["deliveries"])
    for env in envelopes:
        if env["type"] == "obs.cosigned":
            for sig in env["payload"]["att"]:
                require(dumps(sig) in signed, "missing co-signer operation")
            for name in ("sam", "alex"):
                observations = data[f"{name}-node"]["observations"]
                require(observations, f"{name} missing observation")
                for body, signatures in observations:
                    require(json.loads(body) == env["payload"]["statement"] and json.loads(signatures)
                            and all(s in env["payload"]["att"] for s in json.loads(signatures)),
                            "observation differs from settlement evidence")
        elif env["type"] != "auth.mandate":
            require(all(dumps(s) in signed for s in env["att"]), "unmatched ledger authorization")
    for name, required in (("sam", ("DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE")),
                           ("alex", ("PUBLISH", "QUOTE_OFFER", "DELIVER_SEALED", "OBSERVE", "HOLD_RELEASE"))):
        require(all(actions[name, action] for action in required), f"{name} missing Act 1 action")
    return len(cold), len(signed), decisions


def audit(data):
    ledger = data["ledger-sequencer"]
    genesis = validate_genesis(ledger["genesis"].encode())
    require(genesis.validators.signing_profile is SigningProfile.PRODUCTION_128S, "wrong validator profile")
    require(genesis.validators.threshold == 2 and len(genesis.validators.members) == 3,
            "expected a 2-of-3 validator set")
    sizes = Counter()
    votes, envelopes = replay(data, genesis, sizes)
    cold, delegates, spine = verify_nodes(data, genesis, envelopes, sizes)
    bootstrap = len(genesis.initial_acceptances)
    require(sum(sizes.values()) == votes + cold + delegates + spine, "duplicate signature evidence")
    measured = ", ".join(
        f"{alg} {count} × {size:,} = {count * size:,} bytes" for (alg, size), count in sorted(sizes.items())
    )
    return (f"Act 1 audit PASS – {len(ledger['blocks'])} checkpoints, {votes} validator votes, "
            f"{cold - bootstrap} on-stage cold-root, {bootstrap} bootstrap cold-root, "
            f"{delegates} delegate and {spine} SPINE signatures verified. "
            f"{len(ledger['transactions'])} transactions, {len(ledger['postings'])} postings. "
            f"Zero sum per transaction and asset. Account balances match replay.\n{measured}")


if __name__ == "__main__":
    try:
        print(audit(json.load(sys.stdin)))
    except AuditFailure as exc:
        sys.exit(f"Act 1 audit failed – {exc}")
    except HoldRulesError as exc:
        # Not a sign of tampering, and the text holds no evidence data.
        sys.exit(f"Act 1 audit failed – {exc}")
    except Exception as exc:
        # Never echo a payload, environment, signature, validation traceback or log.
        frame = [f for f in traceback.extract_tb(exc.__traceback__) if f.filename.endswith("verify.py")][-1]
        sys.exit(f"Act 1 audit failed – invalid or missing evidence ({type(exc).__name__} in {frame.name} at line {frame.lineno})")

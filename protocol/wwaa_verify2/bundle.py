"""Check a first client transfer while a dispute is active.

The seven attachments are the checkpoint chain, active summary, terms list,
signed root mandate, signed rebind, ordered journal and the opening envelope.
The trusted public directory comes from local storage, never the attachments.
"""

from __future__ import annotations

from .checkpoints import DELEGATE, INVALID, MISMATCH, ROOT, check_chain, check_signature
from .digest import format_digest
from .jcs import canonicalize
from .merkle import leaf_hash, merkle_root_from_hashes, merkle_root_text
from .wire import Refused, require, typed_digest, validate

MISSING = "EXTENSION_MISSING"
FENCED = "WRITER_FENCED"
CAS = "POLICY_EPOCH_CAS_CONFLICT"


def _check_history(chain, history):
    """Rebuild every block and prefix root. Return the authenticated epoch of each effect."""
    require(type(history) is list and len(history) == int(chain[-1]["body"]["history_size"]), MISSING)
    seen, leaves, effects = set(), [], {}
    for block in chain:
        start = len(leaves)
        for tx in history[start:int(block["body"]["history_size"])]:
            validate("ledger.transaction", tx)
            require(tx["tx_id"] not in seen, MISMATCH)
            seen.add(tx["tx_id"])
            leaves.append(leaf_hash(canonicalize(tx)))
            if tx["op"] in {"HOLD_OPEN", "HOLD_FREEZE_SLICE"}:
                key = tx["op"], tx["payload_digest"]
                require(key not in effects, MISMATCH)
                effects[key] = (tx["principal_id"], int(block["body"]["epoch"]))
        require(format_digest(merkle_root_from_hashes(leaves[start:])) == block["tx_root"]
                and format_digest(merkle_root_from_hashes(leaves)) == block["body"]["history_root"], MISMATCH)
    return effects


def _check_effects(summary, terms, envelope, owner, effects):
    """Bind actual hold and dispute payloads to the rows the validators signed."""
    cid = typed_digest("terms", terms)
    require(summary.get("term_cids") == [cid] and canonicalize(envelope["payload"]) == canonicalize(terms),
            "TERM_CID_MISMATCH")
    bare = {k: v for k, v in envelope.items() if k != "att"}
    dispatch = typed_digest("wwap.envelope", bare)
    unit = {"asset_id": terms["asset_id"], "exponent": terms["exponent"]}
    amounts, opens = {}, set()
    for line in terms["holds"]:
        hid = line["hold_id"]
        require(hid not in amounts, MISMATCH)
        amounts[hid] = int(line["amount"])
        opened = {
            "schema": "wwaa-poc/ledger.payload.hold_open/1",
            **unit,
            "hold_id": hid,
            "term_cid": cid,
            "dispatch_digest": dispatch,
            "payer_account": f"spendable:{owner}",
            "hold_account": f"hold:{hid}",
            "amount": line["amount"],
            "max_hold_epochs": line["max_hold_epochs"],
        }
        effect = effects.get(("HOLD_OPEN", typed_digest("ledger.payload.hold_open", opened)))
        require(effect and effect[0] == owner, MISMATCH)
        opens.add(effect[1])
    require(len(opens) == 1, MISMATCH)
    epoch = opens.pop()
    holds = {}
    for h in summary["holds"]:
        hid = h["hold_id"]
        require(hid in amounts and hid not in holds
                and all(h[k] == v for k, v in unit.items())
                and int(h["amount"]) <= amounts[hid], MISMATCH)
        holds[hid] = h
    frozen = set()
    for sl in summary["frozen_slices"]:
        hid = sl["hold_id"]
        require(hid in holds and hid not in frozen and holds[hid]["state"] == "FROZEN"
                and sl["asset_id"] == unit["asset_id"]
                and 0 < int(sl["amount"]) <= int(holds[hid]["amount"]), MISMATCH)
        frozen.add(hid)
        payload = {
            "schema": "wwaa-poc/ledger.payload.hold_freeze_slice/1",
            **unit,
            **sl,
            "hold_account": f"hold:{hid}",
            "frozen_account": f"lien:{sl['slice_id']}",
        }
        effect = effects.get(("HOLD_FREEZE_SLICE", typed_digest("ledger.payload.hold_freeze_slice", payload)))
        require(effect and effect[1] >= epoch, MISMATCH)
    require(frozen and frozen == {hid for hid, h in holds.items() if h["state"] == "FROZEN"}, MISSING)
    pending = sorted(hid for hid, h in holds.items() if h["state"] in {"OPEN", "FROZEN"})
    require(summary.get("unresolved_effects_digest") == typed_digest("ledger.transaction", pending), MISMATCH)
    operations = summary.get("operations", [])
    ids = {op["operation_id"] for op in operations}
    require(len(ids) == len(operations) and envelope["att"][0]["ctx"]["operation_id"] in ids,
            "OPERATION_ID_MISMATCH")
    return epoch


def _check_authority(genesis, summary, mandate, rebind, envelope, opening_epoch, epoch):
    record, update = mandate["body"], rebind["body"]
    owner = record["principal_id"]
    require(owner in genesis["accounts"] and update["account_id"] == owner, "PRINCIPAL_MISMATCH")
    account = genesis["accounts"][owner]
    root = account["cold_root_key"]
    keyset = validate("keyset", account["keyset"])
    commitment = typed_digest("keyset", keyset)
    require(commitment == account["keyset_commitment"] and keyset["cold_root_key_id"] == root["key_id"]
            and keyset["account_id"] == owner, INVALID)
    require(update["expected_policy_epoch"] == keyset["policy_epoch"] == account["policy_epoch"]
            and int(update["policy_epoch"]) == int(keyset["policy_epoch"]) + 1
            and update["predecessor_update_digest"] is None, CAS)
    base = {
        "execution_domain_digest": genesis["ledger"]["execution_domain_digest"],
        "account_id": owner,
        "policy_epoch": keyset["policy_epoch"],
        "keyset_commitment": commitment,
    }
    md = typed_digest("auth.mandate", record)
    require(summary.get("mandate_digests") == [md] and "PAY_HOLD" in record["allowed_actions"]
            and record["policy_digest"] == account["active_policy_root"]
            and record["attenuation"]["issuer_key_id"] == root["key_id"]
            and record["attenuation"]["parent_mandate_digest"] is None, "MANDATE_ISSUER_NOT_COLD_ROOT")
    budget = summary.get("budget_state")
    caps = [int(row["max_amount"]) for row in record["per_asset_limits"]
            if row["asset_id"] == envelope["payload"]["asset_id"]]
    require(budget and budget["budget_authority_id"] == record["budget_authority_id"]
            and budget["asset_id"] == envelope["payload"]["asset_id"]
            and budget["exponent"] == envelope["payload"]["exponent"]
            and caps == [int(budget["spent_amount"]) + int(budget.get("held_amount", "0"))
                         + int(budget["remaining_amount"])], MISMATCH)
    require(int(record["expires_at"]) >= opening_epoch, "VALIDITY_EXPIRED")
    check_signature(mandate["signature"], root, ROOT, opening_epoch, {
        **base, "authority_id": owner, "purpose": "ROOT_MANDATE",
        "payload_digest": md, "audience": record["audience"],
    })
    delegates = {entry["key_id"]: entry for entry in account["delegate_keys"]}
    kid = record.get("delegate_key_id")
    require(kid in keyset["delegate_key_ids"] and kid in delegates, "KEY_NOT_IN_KEYSET")
    issuer = genesis["ledger"]["issuer"]
    check_signature(envelope["att"][0], delegates[kid], DELEGATE, opening_epoch, {
        **base, "purpose": "WWAP_ENVELOPE", "audience": issuer,
        "payload_digest": summary["term_cids"][0], "mandate_digest": md,
    })
    candidates = [rt for rt in genesis["runtimes"].values()
                  if rt["owner_account_id"] is None and rt["delegate_key"]["key_id"] == update["new_delegate_key_id"]]
    require(len(candidates) == 1 and update["new_delegate_key_id"] not in keyset["delegate_key_ids"]
            and ("target_kem_key_id" not in update or update["target_kem_key_id"] == candidates[0]["kem_key"]["key_id"]),
            "KEY_NOT_IN_KEYSET")
    require(update["writer_fence"] == rebind["signature"]["ctx"]["validity_and_fence"]["writer_fence"]
            and update.get("unresolved_effects_digest") == summary["unresolved_effects_digest"], FENCED)
    check_signature(rebind["signature"], root, ROOT, epoch, {
        **base, "authority_id": owner, "purpose": "POLICY_UPDATE",
        "payload_digest": typed_digest("client.rebind", update), "audience": issuer,
    })


def _verify(bundle, genesis):
    require(type(bundle) is dict and bundle.keys() == {"manifest", "items"}, "UNKNOWN_CRITICAL_EXTENSION")
    manifest = validate("bundle.manifest", bundle["manifest"])
    items = bundle["items"]
    require(type(items) is list and len(items) == 7 and manifest["completeness"] == "COMPLETE", MISSING)
    require(any(item["reason"] == "SIGNING_KEYS" and int(item["count"]) > 0 for item in manifest["excluded"]),
            MISSING)
    require(manifest["items_root"] == merkle_root_text([canonicalize(i) for i in items]), MISMATCH)
    chain, summary, terms, mandate, rebind, history, envelope = items
    validate("active_state.summary", summary)
    require(summary == manifest["summary"], MISMATCH)
    for k in ("term_cids", "operations", "budget_state", "unresolved_effects_digest", "mandate_digests",
              "approval_digests", "receipt_digests", "carry_anchors"):
        require(k not in manifest or manifest[k] == summary.get(k), MISMATCH)
    for item, name in ((mandate, "auth.mandate"), (rebind, "client.rebind")):
        require(type(item) is dict and item.keys() == {"body", "signature"}, MISSING)
        validate(name, item["body"])
        validate("signature.block", item["signature"])
    require(type(terms) is list and len(terms) == 1, MISSING)
    validate("terms", terms[0])
    validate("wwap.envelope", envelope)
    require(envelope["type"] == "terms" and len(envelope["att"]) == 1, MISSING)
    require(manifest["writer_fence"] == rebind["body"]["writer_fence"]
            == typed_digest("active_state.summary", summary), FENCED)
    head = check_chain(chain, genesis)
    require(manifest["chain_head"] == manifest["checkpoint_digest"] == head["body_digest"]
            and manifest["snapshot_watermark"] == summary["watermark"] == head["body"]["sequence"],
            "STATUS_WATERMARK_STALE")
    effects = _check_history(chain, history)
    opened = _check_effects(summary, terms[0], envelope, mandate["body"]["principal_id"], effects)
    _check_authority(genesis, summary, mandate, rebind, envelope, opened, int(head["body"]["epoch"]))
    return validate("verify.import_report", {
        "schema": "wwaa-poc/verify.import_report/1",
        "manifest_digest": typed_digest("bundle.manifest", manifest),
        "items_verified": str(len(items)),
        "writer_fence": manifest["writer_fence"],
        "unresolved_effects_digest": summary["unresolved_effects_digest"],
    })


def verify_bundle(bundle, genesis):
    """The socket sends only a report or a registered failure code."""
    try:
        return _verify(bundle, genesis)
    except Refused:
        raise
    except (ValueError, KeyError, TypeError, IndexError, OverflowError, RecursionError) as exc:
        raise Refused("UNTYPED_PROPOSAL") from exc

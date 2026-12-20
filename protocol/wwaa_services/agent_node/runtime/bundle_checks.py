"""Primary import checks and the independent Unix-socket report comparison."""

from __future__ import annotations

import hmac
import secrets
import socket
import struct
from pathlib import Path
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, dumps, encode_frame, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.mandates import ROOT_SIGN_SUITE, verify_signature_block
from wwaa_core.merkle import merkle_root_canonical_text, merkle_root_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_ledger.checkpoint import verify_chain
from wwaa_ledger.quorum import SigningProfile

from wwaa_services.bootstrap.genesis import Genesis

MAX_BUNDLE_BYTES = 16 * 1024 * 1024


def _check(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _id(kind, body):
    return digest_text(record_digest(kind, body))


def unresolved_effects_digest(holds):
    """The policy CAS binds the ordered ids of still-open ledger holds."""
    ids = sorted(h["hold_id"] for h in holds if h["state"] in {"OPEN", "FROZEN"})
    return digest_text(digest(tag_for("ledger.transaction"), dumps(ids)))


def build_bundle(*, chain, summary, terms, mandate, rebind, history, envelope) -> dict[str, Any]:
    """Build a complete single-contract snapshot. No secret material is an attachment."""
    items = [chain, summary, terms, mandate, rebind, history, envelope]
    _check(isinstance(chain, list) and chain, "missing checkpoint chain")
    head = chain[-1]["body_digest"]
    manifest = validate("bundle.manifest", {
        "schema": "wwaa-poc/bundle.manifest/1",
        "snapshot_watermark": chain[-1]["body"]["sequence"],
        "chain_head": head,
        "checkpoint_digest": head,
        "items_root": merkle_root_canonical_text(items),
        "writer_fence": _id("active_state.summary", summary),
        "completeness": "COMPLETE",
        # The owner's root and the runtime's delegate and adjudicator remain in their devices.
        "excluded": [{"reason": "SIGNING_KEYS", "count": "3"}],
        "summary": summary,
        "unresolved_effects_digest": unresolved_effects_digest(summary["holds"]),
    })
    return {"manifest": manifest, "items": items}


def _verify_journal(chain, history, genesis):
    directory = genesis.validators
    valid = verify_chain(
        chain, validator_set=directory.validator_set, key_records=genesis.validator_keys_by_id(),
        expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
        expected_profile=SigningProfile.PRODUCTION_128S,
    )
    _check(valid.valid and directory.threshold == 2 and len(directory.members) == 3,
           "invalid production checkpoint chain")
    _check(isinstance(history, list) and len(history) == int(chain[-1]["body"]["history_size"]),
           "incomplete transaction history")
    encoded, seen, effects = [], set(), {}
    for block in chain:
        body = block["body"]
        _check(all(body[field] == getattr(genesis.ledger, field) for field in ("log_namespace", "branch_id", "issuer")),
               "wrong ledger")
        start = len(encoded)
        end = int(body["history_size"])
        _check(end == start + int(block["compartment_manifest"]["tx_count"]) == int(body["covered_stream_position"]),
               "inconsistent checkpoint cursor")
        for row in history[start:end]:
            tx = validate("ledger.transaction", row)
            _check(tx["tx_id"] not in seen, "duplicate transaction")
            seen.add(tx["tx_id"])
            encoded.append(dumps(tx))
            if tx["op"] in {"HOLD_OPEN", "HOLD_FREEZE_SLICE"}:
                key = (tx["op"], tx["payload_digest"])
                _check(key not in effects, "duplicate transfer effect")
                effects[key] = (int(body["epoch"]), tx["principal_id"])
        _check(merkle_root_text(encoded[start:]) == block["tx_root"]
               and merkle_root_text(encoded) == body["history_root"], "unverified transaction history")
    return effects


def _verify_terms(summary, terms, envelope, effects, owner):
    _check(type(terms) is list and len(terms) == 1, "expected one active contract")
    pinned = validate("terms", terms[0])
    cid = _id("terms", pinned)
    _check(envelope["type"] == "terms" and dumps(envelope["payload"]) == dumps(pinned)
           and summary["term_cids"] == [cid], "terms differ from dispatch")
    unit = {k: pinned[k] for k in ("asset_id", "exponent")}
    original = {}
    opened = set()
    for line in pinned["holds"]:
        hid = line["hold_id"]
        _check(hid not in original, "repeated hold")
        original[hid] = int(line["amount"])
        payload = {
            "schema": "wwaa-poc/ledger.payload.hold_open/1", **unit,
            "hold_id": hid, "hold_account": "hold:" + hid, "payer_account": "spendable:" + owner,
            "amount": line["amount"], "max_hold_epochs": line["max_hold_epochs"],
            "term_cid": cid, "dispatch_digest": _id("wwap.envelope", envelope),
        }
        opening = effects.get(("HOLD_OPEN", _id("ledger.payload.hold_open", payload)))
        _check(opening and opening[1] == owner, "unauthenticated hold opening")
        opened.add(opening[0])
    _check(len(opened) == 1, "inconsistent hold epochs")
    epoch = opened.pop()
    holds = {h["hold_id"]: h for h in summary["holds"]}
    _check(len(holds) == len(summary["holds"]), "duplicate summary hold")
    for hid, hold in holds.items():
        _check(hid in original and int(hold["amount"]) <= original[hid]
               and all(hold[k] == v for k, v in unit.items()), "hold differs from contract")
    frozen = {hid for hid, h in holds.items() if h["state"] == "FROZEN"}
    _check(frozen, "no active dispute")
    for item in summary["frozen_slices"]:
        hid = item["hold_id"]
        _check(hid in frozen and item["asset_id"] == pinned["asset_id"]
               and 0 < int(item["amount"]) <= int(holds[hid]["amount"]), "invalid slice")
        frozen.remove(hid)
        payload = {
            "schema": "wwaa-poc/ledger.payload.hold_freeze_slice/1", **unit, **item,
            "hold_account": "hold:" + hid, "frozen_account": "lien:" + item["slice_id"],
        }
        freeze = effects.get(("HOLD_FREEZE_SLICE", _id("ledger.payload.hold_freeze_slice", payload)))
        _check(freeze and freeze[0] >= epoch, "unauthenticated dispute")
    _check(not frozen, "missing slice")
    return epoch


def _verify_transfer(bundle, genesis):
    _check(isinstance(bundle, dict) and set(bundle) == {"manifest", "items"}, "unknown bundle fields")
    items = bundle["items"]
    _check(isinstance(items, list) and len(items) == 7, "incomplete bundle")
    chain, summary, terms, mandate, rebind, history, envelope = items
    manifest = validate("bundle.manifest", bundle["manifest"])
    rebuilt = build_bundle(chain=chain, summary=summary, terms=terms, mandate=mandate, rebind=rebind,
                           history=history, envelope=envelope)
    _check(dumps(manifest) == dumps(rebuilt["manifest"]), "manifest mismatch")
    _check(summary["watermark"] == manifest["snapshot_watermark"], "snapshot watermark mismatch")
    for signed in (mandate, rebind):
        _check(isinstance(signed, dict) and set(signed) == {"body", "signature"}, "invalid signed attachment")
    update = validate("client.rebind", rebind["body"])
    prior = validate("auth.mandate", mandate["body"])
    validate("wwap.envelope", envelope)
    _check(len(envelope["att"]) == 1, "missing or ambiguous envelope signature")
    owner = update["account_id"]
    account = genesis.account(owner)
    root = account.cold_root_key
    _check(root and account.policy_epoch is not None and account.keyset_commitment == _id("keyset", account.keyset),
           "missing account anchor")
    _check(update["expected_policy_epoch"] == str(account.policy_epoch)
           and update["predecessor_update_digest"] is None, "invalid rebind predecessor")
    targets = [rt for rt in genesis.runtimes.values() if rt.is_standby
               and rt.delegate_key_id == update["new_delegate_key_id"]]
    _check(len(targets) == 1 and update["new_delegate_key_id"] not in account.keyset["delegate_key_ids"]
           and update.get("target_kem_key_id", targets[0].kem_key.key_id) == targets[0].kem_key.key_id,
           "invalid target runtime")
    _check(manifest["writer_fence"] == update["writer_fence"]
           and manifest["unresolved_effects_digest"] == summary["unresolved_effects_digest"]
           == update["unresolved_effects_digest"], "signed fence or unresolved effects mismatch")
    md = _id("auth.mandate", prior)
    _check(prior["principal_id"] == owner and prior["policy_digest"] == account.active_policy_root
           and prior["attenuation"]["issuer_key_id"] == root.key_id
           and prior["attenuation"]["parent_mandate_digest"] is None
           and "PAY_HOLD" in prior["allowed_actions"] and summary["mandate_digests"] == [md],
           "mandate mismatch")
    budget = summary["budget_state"]
    limits = [int(a["max_amount"]) for a in prior["per_asset_limits"] if a["asset_id"] == budget["asset_id"]]
    _check(budget["budget_authority_id"] == prior["budget_authority_id"]
           and budget["asset_id"] == envelope["payload"]["asset_id"]
           and budget["exponent"] == envelope["payload"]["exponent"]
           and limits == [int(budget["spent_amount"]) + int(budget.get("held_amount", "0"))
                         + int(budget["remaining_amount"])], "budget mismatch")
    effects = _verify_journal(chain, history, genesis)
    opened = _verify_terms(summary, terms, envelope, effects, owner)
    dispatch = envelope["att"][0]
    ops = {op["operation_id"] for op in summary["operations"]}
    _check(len(ops) == len(summary["operations"]) and dispatch["ctx"]["operation_id"] in ops,
           "missing original operation")
    delegate = next((k for k in account.delegate_keys if k.key_id == prior["delegate_key_id"]), None)
    _check(delegate and dispatch["ctx"].get("mandate_digest") == md and int(prior["expires_at"]) >= opened,
           "unbound or expired delegation")

    def authenticate(sig, key, purpose, target, payload_id, epoch, fence=None):
        reasons = verify_signature_block(
            sig, expected_purpose=purpose, expected_payload_digest=payload_id,
            expected_suite=ROOT_SIGN_SUITE if key is root else SUITE_SLH_DSA_128F,
            key_record=key.key_record, expected_key_id=key.key_id,
        )
        _check(not reasons, f"invalid {purpose.value} signature")
        ctx = sig["ctx"]
        window = ctx["validity_and_fence"]
        _check(ctx["account_id"] == owner and ctx["execution_domain_digest"] == genesis.ledger.execution_domain_digest
               and ctx["audience"] == target and ctx["policy_epoch"] == str(account.policy_epoch)
               and (key is not root or ctx["authority_id"] == owner)
               and ctx["keyset_commitment"] == account.keyset_commitment
               and int(window["not_before"]) <= epoch <= int(window["expires_at"])
               and window["writer_fence"] == fence, f"invalid {purpose.value} scope")

    authenticate(mandate["signature"], root, SignPurpose.ROOT_MANDATE, prior["audience"], md, opened)
    authenticate(dispatch, delegate, SignPurpose.WWAP_ENVELOPE, genesis.ledger.issuer,
                 summary["term_cids"][0], opened)
    authenticate(rebind["signature"], root, SignPurpose.POLICY_UPDATE, genesis.ledger.issuer,
                 _id("client.rebind", update), int(chain[-1]["body"]["epoch"]), manifest["writer_fence"])
    return validate("verify.import_report", {
        "schema": "wwaa-poc/verify.import_report/1",
        "manifest_digest": _id("bundle.manifest", manifest),
        "items_verified": str(len(items)),
        "writer_fence": manifest["writer_fence"],
        "unresolved_effects_digest": manifest["unresolved_effects_digest"],
    })


def verify_bundle(bundle: dict[str, Any], genesis: Genesis) -> dict[str, Any]:
    """Check the pinned production chain, payloads, authority and signed snapshot."""
    try:
        return _verify_transfer(bundle, genesis)
    except (KeyError, IndexError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid transfer evidence") from exc


def _receive(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ValueError("incomplete verifier response")
        data.extend(part)
    return bytes(data)


def request_verifier_report(bundle: dict[str, Any], socket_path: Path) -> dict[str, Any]:
    """Request independent evidence verification without trusting a caller-provided verdict."""
    request = validate("verify.request", {
        "schema": "wwaa-poc/verify.request/1", "v": 1, "req_id": secrets.token_hex(16),
        "type": "VERIFY_IMPORT", "manifest": bundle["manifest"],
    })
    encoded = dumps(bundle)
    _check(len(encoded) <= MAX_BUNDLE_BYTES, "bundle size exceeds verification limit")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(120)
            conn.connect(str(socket_path))
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
            _check(struct.unpack("iII", cred)[1] == 10007, "unexpected verifier uid")
            conn.sendall(encode_frame(request))
            conn.sendall(len(encoded).to_bytes(4, "big"))
            conn.sendall(encoded)
            size = int.from_bytes(_receive(conn, 4), "big")
            _check(0 < size <= MAX_FRAME_BODY, "invalid verifier response length")
            response = validate("verify.response", loads_strict(_receive(conn, size), reject_noncanonical=True))
    except (OSError, AttributeError, struct.error) as exc:
        raise ValueError("independent verifier unavailable") from exc
    _check(response["req_id"] == request["req_id"], "unexpected verifier response")
    _check(response["result"] == "VERIFIED", f"independent verifier refused {response['code']}")
    return response["report"]


def compare_with_verifier(bundle: dict[str, Any], genesis: Genesis, socket_path: Path) -> dict[str, Any]:
    primary = verify_bundle(bundle, genesis)
    secondary = request_verifier_report(bundle, socket_path)
    _check(hmac.compare_digest(dumps(primary), dumps(secondary)), "inconsistent verification reports")
    return primary

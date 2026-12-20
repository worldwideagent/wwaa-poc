"""Verify the public checkpoint chain using only provisioned trust anchors."""

from __future__ import annotations

from .jcs import canonicalize
from .merkle import merkle_root_text
from .slhdsa import DEFAULT_CONTEXT, verify
from .wire import require, typed_digest, validate

ROOT = "slh-dsa-shake-128s"
DELEGATE = "slh-dsa-shake-128f"
INVALID = "EVIDENCE_SIGNATURE_INVALID"
MISMATCH = "PAYLOAD_DIGEST_MISMATCH"


def check_signature(signature, entry, suite, epoch, expected):
    """Bind context, key, algorithm and window before performing FIPS 205 verification."""
    validate("signature.block", signature)
    key = validate("key", entry["key"])
    ctx = signature["ctx"]
    require(entry["key_id"] == typed_digest("key", key) == signature["key_id"], "KEY_NOT_IN_KEYSET")
    require(key["suite_id"] == suite == signature["alg"] == ctx["suite_id"], INVALID)
    require(all(ctx.get(k) == v for k, v in expected.items()), INVALID)
    window = ctx["validity_and_fence"]
    require(int(window["not_before"]) <= epoch, "NOT_YET_VALID")
    require(epoch <= int(window["expires_at"]), "VALIDITY_EXPIRED")
    require(verify(suite, bytes.fromhex(key["public_key"]), canonicalize(ctx),
                   bytes.fromhex(signature["sig"]), DEFAULT_CONTEXT), INVALID)


def check_chain(chain, genesis):
    """Require consecutive checkpoints rooted in the local production validator set."""
    validators = genesis["validators"]
    ledger = genesis["ledger"]
    members = {member["key_id"]: member for member in validators["members"]}
    vset = validate("validator_set", validators["validator_set"])
    commitment = typed_digest("validator_set", vset)
    require(len(members) == len(validators["members"]) == 3 and set(vset["key_ids"]) == members.keys()
            and len({m["validator_id"] for m in members.values()}) == 3
            and validators["signing_profile"] == "production-128s"
            and validators["threshold"] == vset["threshold"] == 2
            and validators["validator_set_digest"] == commitment, INVALID)
    require(type(chain) is list and chain, "EXTENSION_MISSING")
    previous, epoch, issued, count = None, 0, 0, 0
    for seq, block in enumerate(chain):
        validate("finalized.checkpoint", block)
        body = block["body"]
        digest = typed_digest("ledger.checkpoint", body)
        require(block["signing_profile"] == "production-128s" and block["status"] == "ISSUED_FINAL"
                and body["status"] == "PROPOSED", INVALID)
        require(block["body_digest"] == digest and body["previous_checkpoint_digest"] == previous
                and int(body["sequence"]) == seq and body["validator_set_digest"] == commitment
                and body["threshold"] == vset["threshold"]
                and all(body[k] == ledger[k] for k in ("issuer", "log_namespace", "branch_id")), MISMATCH)
        require(int(body["epoch"]) >= epoch and int(body["issued_at"]) >= issued, "STATUS_WATERMARK_STALE")
        epoch, issued = int(body["epoch"]), int(body["issued_at"])
        manifest = block["compartment_manifest"]
        leaves = manifest["compartments"]
        labels = [leaf["label"] for leaf in leaves]
        count += int(manifest["tx_count"])
        require(labels == sorted(set(labels)) and int(body["history_size"]) == count
                and int(body["covered_stream_position"]) == count
                and block["tx_root"] == manifest["tx_root"]
                and typed_digest("compartment.manifest", manifest) == body["compartment_manifest_digest"]
                and merkle_root_text([canonicalize(leaf) for leaf in leaves]) == body["omniroot"], MISMATCH)
        voters = set()
        for vote in block["signatures"]:
            sig = vote["signature"]
            kid = sig["key_id"]
            require(kid in members and kid not in voters and vote["body_digest"] == digest
                    and vote.get("signing_profile", "production-128s") == "production-128s", INVALID)
            require(sig["ctx"]["validity_and_fence"]["writer_fence"] is None, INVALID)
            check_signature(sig, members[kid], ROOT, issued, {
                "execution_domain_digest": ledger["execution_domain_digest"],
                "account_id": members[kid]["validator_id"],
                "authority_id": ledger["issuer"],
                "audience": ledger["log_namespace"],
                "purpose": "CHECKPOINT",
                "payload_digest": digest,
                "policy_epoch": body["epoch"],
                "keyset_commitment": commitment,
                "operation_id": f"checkpoint:{body['log_namespace']}:{body['branch_id']}:{seq}",
            })
            voters.add(kid)
        require(len(voters) >= vset["threshold"], INVALID)
        previous = digest
    return chain[-1]

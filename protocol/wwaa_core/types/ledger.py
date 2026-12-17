"""Ledger transaction, checkpoint, equivocation and the per-operation payloads.

Operation names are spelled here and again in ``wwaa_ledger.txtypes``. The
two modules cannot import each other. ``test_ledger`` locks the copies.

Posting amounts are unsigned strings plus a ``CREDIT`` or ``DEBIT`` direction.
Appendix C.1's signed integer units lost to the no-sign amount rule. A
transaction balances per ``(asset_id, exponent)``. This package checks that
shape. It does not decide which account kind an operation may touch; that is
the handler's job.

Checkpoint field names are the spec sketch on p.464, plus ``validator_set_digest``
and ``threshold``. ``epoch`` here is the checkpoint epoch, not an account
policy epoch. ``status`` inside the signed body is ``PROPOSED``. Finality is
the detached ``validator.signature`` set, so the body is not rewritten to a
final status before quorum. Appendix C.4's embedded ``signatures`` list lost
to that separate type. ``history_root`` and ``omniroot`` are digests of trees
this package does not build.

Equivocation evidence is shape only. A checkpoint slot keeps the coordinate
this record already had. An observation slot names ``subject_ref``, ``role``
and ``kind`` and carries ``WWAP_ENVELOPE`` signatures. Signature bytes are
not verified here. ``finalized.checkpoint`` is a separate record.
``ledger.checkpoint`` remains ``PROPOSED``.
"""

from __future__ import annotations

import copy
from typing import Any

from wwaa_core.canonical import format_index, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, HASH_SUITE
from wwaa_core.types.auth import SignedContext
from wwaa_core.types.examples import D, H, ex
from wwaa_core.types.model import (
    Field,
    Record,
    SchemaError,
    amount,
    arr,
    asset,
    const,
    digest,
    enum,
    hexbytes,
    ident,
    index,
    integer,
    label,
    obj,
    ref,
    schema_field,
)
from wwaa_core.types.refs import ACCOUNT_REF_PATTERN

LEDGER_OPS: tuple[str, ...] = (
    "ISSUE_FIXTURE",
    "BOND_POST",
    "BOND_RELEASE",
    "HOLD_OPEN",
    "HOLD_SETTLE",
    "HOLD_RELEASE",
    "HOLD_REFUND_BREACH",
    "HOLD_FREEZE_SLICE",
    "HOLD_DISPOSE",
    "DEMURRAGE_SWEEP",
    "BOND_FREEZE",
    "BOND_SLASH",
    "BOND_UNFREEZE",
    "CLOCK_ADVANCE",
    "DECISION_RECORD",
    "POLICY_UPDATE",
)
ZERO_POSTING: frozenset[str] = frozenset({"CLOCK_ADVANCE", "DECISION_RECORD", "POLICY_UPDATE"})
_SIGNING_PROFILES = ("production-128s", "test-128f")
_SLOT_TYPES = ("checkpoint", "observation")
_LEAF = (
    ident("label"),
    const("schema", "wwaa-poc/compartment.leaf/1"),
    digest("revision_root"),
    hexbytes("blinding", nbytes=32),
)


def _acct(name: str) -> Field:
    return Field(name, "str", pattern=ACCOUNT_REF_PATTERN)


def _head(type_id: str, *fields: Field) -> tuple[Field, ...]:
    return (schema_field(type_id), asset("asset_id"), integer("exponent", minimum=0, maximum=18), *fields)


def _ex(type_id: str, **fields: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"asset_id": FIXTURE_ASSET_ID, "exponent": FIXTURE_ASSET_EXPONENT}
    body.update(fields)
    return ex(type_id, **body)


def _checkpoint_sig(payload: str, sig_byte: int) -> dict[str, Any]:
    ctx = copy.deepcopy(SignedContext.example)
    ctx["purpose"] = "CHECKPOINT"
    ctx["suite_id"] = "slh-dsa-shake-128s"
    ctx["payload_digest"] = payload
    return ex(
        "signature.block",
        alg="slh-dsa-shake-128s",
        key_id=D(4),
        sig=H(sig_byte, 32),
        ctx=ctx,
    )


class IssueFixture(Record):
    """Mint fixture units onto a spendable account. PoC genesis op, not a spec journal code."""

    type_id = "ledger.payload.issue_fixture"
    origin = "poc; PLAN op ISSUE_FIXTURE"
    fields = _head(type_id, _acct("beneficiary_account"), amount("amount"))
    example = _ex(type_id, beneficiary_account="spendable:acct-a", amount="1000000")


class BondPost(Record):
    """Move units from a spendable account into a free bond. Binds bond terms."""

    type_id = "ledger.payload.bond_post"
    origin = "PLAN op BOND_POST; appendix C.3"
    fields = _head(
        type_id,
        digest("bond_terms_digest"),
        _acct("payer_account"),
        _acct("bond_account"),
        amount("amount"),
    )
    example = _ex(
        type_id,
        bond_terms_digest=D(100),
        payer_account="spendable:acct-a",
        bond_account="bond_free:bond-1",
        amount="400000000",
    )


class BondRelease(Record):
    """Return free bond units to a spendable account."""

    type_id = "ledger.payload.bond_release"
    origin = "PLAN op BOND_RELEASE"
    fields = _head(
        type_id,
        digest("bond_terms_digest"),
        _acct("bond_account"),
        _acct("payee_account"),
        amount("amount"),
    )
    example = _ex(
        type_id,
        bond_terms_digest=D(100),
        bond_account="bond_free:bond-1",
        payee_account="spendable:acct-a",
        amount="400000000",
    )


class HoldOpen(Record):
    """Open a hold. Binds ``term_cid`` and the dispatch digest (spec p.275)."""

    type_id = "ledger.payload.hold_open"
    origin = "PLAN op HOLD_OPEN; spec p.275"
    fields = _head(
        type_id,
        ident("hold_id"),
        digest("term_cid"),
        digest("dispatch_digest"),
        _acct("payer_account"),
        _acct("hold_account"),
        amount("amount"),
        index("max_hold_epochs"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        term_cid=D(30),
        dispatch_digest=D(62),
        payer_account="spendable:acct-a",
        hold_account="hold:hold-1",
        amount="400000000",
        max_hold_epochs="24",
    )


class HoldSettle(Record):
    """Pay a hold out to the payee. Appendix B's CAPTURE is this opcode."""

    type_id = "ledger.payload.hold_settle"
    origin = "PLAN op HOLD_SETTLE"
    fields = _head(
        type_id,
        ident("hold_id"),
        _acct("hold_account"),
        _acct("payee_account"),
        amount("amount"),
        digest("basis_digest"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        hold_account="hold:hold-1",
        payee_account="spendable:acct-b",
        amount="400000000",
        basis_digest=D(64),
    )


class HoldReleasePayload(Record):
    """Return a hold to the payer. Appendix B's RELEASE is this opcode."""

    type_id = "ledger.payload.hold_release"
    origin = "PLAN op HOLD_RELEASE"
    fields = _head(
        type_id,
        ident("hold_id"),
        _acct("hold_account"),
        _acct("payer_account"),
        amount("amount"),
        digest("basis_digest"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        hold_account="hold:hold-1",
        payer_account="spendable:acct-a",
        amount="400000000",
        basis_digest=D(64),
    )


class HoldRefundBreach(Record):
    """Refund a hold because a pinned rule failed. Appendix B's REFUND is this opcode."""

    type_id = "ledger.payload.hold_refund_breach"
    origin = "PLAN op HOLD_REFUND_BREACH"
    fields = _head(
        type_id,
        ident("hold_id"),
        _acct("hold_account"),
        _acct("payer_account"),
        amount("amount"),
        digest("basis_digest"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        hold_account="hold:hold-1",
        payer_account="spendable:acct-a",
        amount="400000000",
        basis_digest=D(64),
    )


class HoldFreezeSlice(Record):
    """Freeze a slice of a hold. The plan's name; appendix C.3's HOLD_FREEZE lost."""

    type_id = "ledger.payload.hold_freeze_slice"
    origin = "PLAN op HOLD_FREEZE_SLICE; spec p.378 covers the disputed slice only"
    fields = _head(
        type_id,
        ident("hold_id"),
        ident("slice_id"),
        _acct("hold_account"),
        _acct("frozen_account"),
        amount("amount"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        slice_id="slice-1",
        hold_account="hold:hold-1",
        frozen_account="lien:slice-1",
        amount="50000000",
    )


class HoldDispose(Record):
    """Apply a disposition digest to a frozen slice. The record does not split the amount."""

    type_id = "ledger.payload.hold_dispose"
    origin = "PLAN op HOLD_DISPOSE; conservation is on dispute.disposition"
    fields = _head(
        type_id,
        ident("hold_id"),
        digest("disposition_digest"),
        _acct("frozen_account"),
        amount("amount"),
    )
    example = _ex(
        type_id,
        hold_id="hold-1",
        disposition_digest=D(74),
        frozen_account="lien:slice-1",
        amount="50000000",
    )


class DemurrageSweep(Record):
    """Sweep decay from a spendable account to the collector (spec p.159).

    The fee arithmetic lives in the money package. This payload only names
    the accounts, the amount, and the accrual key.
    """

    type_id = "ledger.payload.demurrage_sweep"
    origin = "PLAN op DEMURRAGE_SWEEP; spec p.159"
    fields = _head(
        type_id,
        _acct("source_account"),
        _acct("collector_account"),
        amount("amount"),
        digest("policy_digest"),
        index("interval_epochs"),
        index("balance_version"),
        ident("accrual_key"),
    )
    example = _ex(
        type_id,
        source_account="spendable:acct-a",
        collector_account="commons:collector",
        amount="1000",
        policy_digest=D(101),
        interval_epochs="1",
        balance_version="3",
        accrual_key="accrual-1",
    )


class BondFreeze(Record):
    """Freeze bond units against a decision record. No immediate slash (spec p.63)."""

    type_id = "ledger.payload.bond_freeze"
    origin = "PLAN op BOND_FREEZE; appendix C.6"
    fields = _head(
        type_id,
        _acct("bond_account"),
        _acct("frozen_account"),
        amount("amount"),
        digest("decision_digest"),
    )
    example = _ex(
        type_id,
        bond_account="bond_free:bond-1",
        frozen_account="bond_frozen:bond-1",
        amount="100000000",
        decision_digest=D(102),
    )


class BondSlash(Record):
    """Move frozen bond units to the claimant after the response window."""

    type_id = "ledger.payload.bond_slash"
    origin = "PLAN op BOND_SLASH; appendix C.6"
    fields = _head(
        type_id,
        _acct("frozen_account"),
        _acct("payee_account"),
        amount("amount"),
        digest("decision_digest"),
    )
    example = _ex(
        type_id,
        frozen_account="bond_frozen:bond-1",
        payee_account="spendable:acct-a",
        amount="100000000",
        decision_digest=D(102),
    )


class BondUnfreeze(Record):
    """Return frozen bond units to the free bond."""

    type_id = "ledger.payload.bond_unfreeze"
    origin = "PLAN op BOND_UNFREEZE"
    fields = _head(
        type_id,
        _acct("frozen_account"),
        _acct("bond_account"),
        amount("amount"),
        digest("decision_digest"),
    )
    example = _ex(
        type_id,
        frozen_account="bond_frozen:bond-1",
        bond_account="bond_free:bond-1",
        amount="100000000",
        decision_digest=D(102),
    )


class PayloadClockAdvance(Record):
    """Advance the logical clock by one epoch. Zero postings."""

    type_id = "ledger.payload.clock_advance"
    origin = "PLAN op CLOCK_ADVANCE; a zero-posting op"
    fields = (
        schema_field(type_id),
        index("from_epoch"),
        index("to_epoch"),
    )
    example = ex(type_id, from_epoch="1", to_epoch="2")

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        from wwaa_core.types.checks import require_successor

        require_successor("ledger.payload.clock_advance.to_epoch", obj["from_epoch"], obj["to_epoch"])


class PayloadDecisionRecord(Record):
    """Point a zero-posting transaction at a ``decision.record`` digest."""

    type_id = "ledger.payload.decision_record"
    origin = "PLAN op DECISION_RECORD"
    fields = (schema_field(type_id), digest("decision_record_digest"))
    example = ex(type_id, decision_record_digest=D(102))


class PayloadPolicyUpdate(Record):
    """Point a zero-posting transaction at an ``auth.policy_update`` digest."""

    type_id = "ledger.payload.policy_update"
    origin = "PLAN op POLICY_UPDATE"
    fields = (schema_field(type_id), digest("policy_update_digest"))
    example = ex(type_id, policy_update_digest=D(41))


class Posting(Record):
    """One side of a balanced transaction. ``amount`` is unsigned."""

    type_id = "ledger.posting"
    origin = "appendix C.1; direction plus unsigned amount is a PoC replacement of signed units"
    fields = (
        schema_field(type_id),
        index("ordinal"),
        _acct("account_ref"),
        asset("asset_id"),
        integer("exponent", minimum=0, maximum=18),
        enum("direction", ("CREDIT", "DEBIT")),
        amount("amount"),
    )
    example = ex(
        type_id,
        ordinal="0",
        account_ref="issuer",
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        direction="DEBIT",
        amount="1000000",
    )


class LedgerTransaction(Record):
    """A journal transaction. The payload is a digest, not an embedded union.

    Zero-posting operations are exactly ``CLOCK_ADVANCE``, ``DECISION_RECORD``
    and ``POLICY_UPDATE``. Every other operation has at least two postings,
    and credits equal debits for each asset and exponent. Ordinals are
    ``"0"``, ``"1"``, ... in position order.
    """

    type_id = "ledger.transaction"
    origin = "appendix C.1; payload_digest avoids embedding a payload union"
    fields = (
        schema_field(type_id),
        ident("tx_id"),
        enum("op", LEDGER_OPS),
        ident("idem_key"),
        ident("principal_id"),
        digest("payload_digest"),
        digest("reversal_of", null=True),
        digest("decision_ref", null=True),
        arr("postings", ref("_", "ledger.posting"), min_items=0),
    )
    example = ex(
        type_id,
        tx_id="tx-1",
        op="ISSUE_FIXTURE",
        idem_key="idem-1",
        principal_id="acct-a",
        payload_digest=D(103),
        reversal_of=None,
        decision_ref=None,
        postings=[
            ex(
                "ledger.posting",
                ordinal="0",
                account_ref="issuer",
                asset_id=FIXTURE_ASSET_ID,
                exponent=FIXTURE_ASSET_EXPONENT,
                direction="DEBIT",
                amount="1000000",
            ),
            ex(
                "ledger.posting",
                ordinal="1",
                account_ref="spendable:acct-a",
                asset_id=FIXTURE_ASSET_ID,
                exponent=FIXTURE_ASSET_EXPONENT,
                direction="CREDIT",
                amount="1000000",
            ),
        ],
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        postings = obj["postings"]
        for position, posting in enumerate(postings):
            if posting["ordinal"] != format_index(position):
                raise SchemaError("ledger.transaction.postings", "ordinals must be 0, 1, ... in order")
        if obj["op"] in ZERO_POSTING:
            if postings:
                raise SchemaError("ledger.transaction.postings", "this operation posts nothing")
            return
        if len(postings) < 2:
            raise SchemaError("ledger.transaction.postings", "a posting operation needs at least two postings")
        groups: dict[tuple[str, int], list[int]] = {}
        for posting in postings:
            key = (posting["asset_id"], posting["exponent"])
            totals = groups.setdefault(key, [0, 0])
            slot = 0 if posting["direction"] == "CREDIT" else 1
            totals[slot] += parse_amount(posting["amount"])
        for (asset_id, _exponent), (credit, debit) in groups.items():
            if credit != debit:
                raise SchemaError("ledger.transaction.postings", f"unbalanced asset {asset_id}")


class CheckpointBlock(Record):
    """Proposed checkpoint body. Spec p.464 names, plus validator set, threshold, roots.

    ``history_root`` and ``omniroot`` are cumulative digests as the plan states.
    This record does not construct the trees. See the module docstring.
    """

    type_id = "ledger.checkpoint"
    origin = "spec p.464 sketch; validator_set_digest and threshold from the plan"
    fields = (
        schema_field(type_id),
        ident("issuer"),
        ident("log_namespace"),
        ident("branch_id"),
        index("epoch"),
        index("sequence"),
        digest("previous_checkpoint_digest", null=True),
        const("hash_suite", HASH_SUITE),
        digest("omniroot"),
        digest("history_root"),
        index("history_size"),
        digest("compartment_manifest_digest"),
        index("covered_stream_position"),
        const("status", "PROPOSED"),
        index("issued_at"),
        digest("validator_set_digest"),
        integer("threshold", minimum=1, maximum=64),
    )
    example = ex(
        type_id,
        issuer="seq-1",
        log_namespace="ledger",
        branch_id="branch-1",
        epoch="1",
        sequence="1",
        previous_checkpoint_digest=None,
        hash_suite=HASH_SUITE,
        omniroot=D(110),
        history_root=D(111),
        history_size="1",
        compartment_manifest_digest=D(112),
        covered_stream_position="1",
        status="PROPOSED",
        issued_at="10",
        validator_set_digest=D(113),
        threshold=1,
    )


class ValidatorSet(Record):
    """The validator keys and threshold a checkpoint binds by digest."""

    type_id = "validator_set"
    origin = "poc; the plan's validator-set digest needs an object to hash"
    fields = (
        schema_field(type_id),
        integer("threshold", minimum=1, maximum=64),
        arr("key_ids", digest("key_id"), min_items=1, unique=True),
    )
    example = ex(type_id, threshold=1, key_ids=[D(4)])

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["threshold"] > len(obj["key_ids"]):
            raise SchemaError("validator_set.threshold", "threshold exceeds the key set")


class ValidatorSignature(Record):
    """One validator's detached signature over a proposed checkpoint body.

    Without ``signing_profile``, or with ``production-128s``, the algorithm is
    ``slh-dsa-shake-128s`` (appendix C.5). ``test-128f`` is accepted only when
    the record carries that profile. The signed-context purpose is
    ``CHECKPOINT`` and its payload digest is the body digest. This record does
    not verify the signature bytes.
    """

    type_id = "validator.signature"
    origin = "appendix C.5; detached from the p.464 body, which remains PROPOSED"
    fields = (
        schema_field(type_id),
        digest("body_digest"),
        ref("signature", "signature.block"),
        enum("signing_profile", _SIGNING_PROFILES, optional=True),
    )
    example = ex(type_id, body_digest=D(114), signature=_checkpoint_sig(D(114), 0x41))

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        _require_profile_sig(
            obj["signature"],
            obj["body_digest"],
            "validator.signature",
            obj.get("signing_profile", "production-128s"),
        )


class EquivocationEvidence(Record):
    """Two conflicting signatures at one declared slot (spec p.104, appendix C.6).

    Absent ``slot_type`` means a checkpoint slot, and that form is the one this
    record already published. An observation slot nulls the checkpoint
    coordinate and names ``subject_ref``, ``role`` and ``kind``. Shape only:
    same key id, different body digests, and each signature's payload digest
    equals its body digest. No cryptographic verify.
    """

    type_id = "equivocation.evidence"
    origin = "spec p.104; appendix C.6. Verification is out of this package"
    fields = (
        schema_field(type_id),
        ident("issuer", null=True),
        ident("log_namespace", null=True),
        ident("branch_id", null=True),
        index("sequence", null=True),
        digest("key_id"),
        digest("first_body_digest"),
        digest("second_body_digest"),
        ref("first_signature", "signature.block"),
        ref("second_signature", "signature.block"),
        enum("slot_type", _SLOT_TYPES, optional=True),
        enum("signing_profile", _SIGNING_PROFILES, optional=True),
        digest("subject_ref", optional=True),
        label("role", optional=True),
        label("kind", optional=True),
    )
    example = ex(
        type_id,
        issuer="seq-1",
        log_namespace="ledger",
        branch_id="branch-1",
        sequence="1",
        key_id=D(4),
        first_body_digest=D(115),
        second_body_digest=D(116),
        first_signature=_checkpoint_sig(D(115), 0x42),
        second_signature=_checkpoint_sig(D(116), 0x43),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["first_body_digest"] == obj["second_body_digest"]:
            raise SchemaError("equivocation.evidence", "the two body digests must differ")
        _require_slot_sigs(obj)
        if obj["first_signature"]["key_id"] != obj["key_id"] or obj["second_signature"]["key_id"] != obj["key_id"]:
            raise SchemaError("equivocation.evidence.key_id", "both signatures must use the named key")


class CompartmentManifest(Record):
    """Sub-state leaves bound to a block's transaction root.

    The chain hashes this object with ``digest("wwaa-poc/v1/compartment.manifest",
    canonical bytes)``. Every field enters that preimage. ``compartment.leaf``
    is an inline object, not a separate record type.
    """

    type_id = "compartment.manifest"
    origin = "spec p.242; the chain package's compartment manifest"
    fields = (
        schema_field(type_id),
        arr("compartments", obj("_", _LEAF), min_items=0),
        digest("tx_root"),
        index("tx_count"),
    )
    example = ex(
        type_id,
        compartments=[
            {
                "label": "holds-disputes",
                "schema": "wwaa-poc/compartment.leaf/1",
                "revision_root": D(112),
                "blinding": "00" * 32,
            }
        ],
        tx_root=D(111),
        tx_count="1",
    )


class FinalizedCheckpoint(Record):
    """A checkpoint after quorum. The embedded body remains ``PROPOSED``.

    ``signing_profile`` is required here so a production block and a
    ``test-128f`` block cannot be confused. Validator votes carry the profile
    only when they use the test parameter set.
    """

    type_id = "finalized.checkpoint"
    origin = "the chain package's finalised checkpoint; ledger.checkpoint is unchanged"
    fields = (
        schema_field(type_id),
        const("status", "ISSUED_FINAL"),
        enum("signing_profile", _SIGNING_PROFILES),
        digest("body_digest"),
        digest("tx_root"),
        ref("compartment_manifest", "compartment.manifest"),
        ref("body", "ledger.checkpoint"),
        arr("signatures", ref("_", "validator.signature"), min_items=0, max_items=64),
    )
    example = ex(
        type_id,
        status="ISSUED_FINAL",
        signing_profile="production-128s",
        body_digest=D(114),
        tx_root=D(111),
        compartment_manifest=copy.deepcopy(CompartmentManifest.example),
        body=copy.deepcopy(CheckpointBlock.example),
        signatures=[copy.deepcopy(ValidatorSignature.example)],
    )


class DecisionRecord(Record):
    """Recorded finding. ``EQUIVOCATION_PROVEN`` is a finding, not a gate denial.

    Appendix C.6. Appeal is ``RECORDED_NO_PROCESS``. This record does not slash.
    """

    type_id = "decision.record"
    origin = "appendix C.6, spec p.163"
    fields = _head(
        type_id,
        const("duty", "ONE_STATEMENT_PER_COORDINATE"),
        digest("evidence_digest"),
        const("finding", "EQUIVOCATION_PROVEN"),
        ident("subject_authority_id"),
        ident("authority_id"),
        amount("amount"),
        amount("remaining_cap"),
        const("appeal", "RECORDED_NO_PROCESS"),
    )
    example = _ex(
        type_id,
        duty="ONE_STATEMENT_PER_COORDINATE",
        evidence_digest=D(117),
        finding="EQUIVOCATION_PROVEN",
        subject_authority_id="acct-b",
        authority_id="authority-a",
        amount="100000000",
        remaining_cap="300000000",
        appeal="RECORDED_NO_PROCESS",
    )


def _require_checkpoint_sig(block: dict[str, Any], body_digest: str, path: str) -> None:
    if block["alg"] != "slh-dsa-shake-128s":
        raise SchemaError(path, "checkpoint signatures use slh-dsa-shake-128s")
    if block["ctx"]["purpose"] != "CHECKPOINT":
        raise SchemaError(path, "checkpoint signatures use purpose CHECKPOINT")
    if block["ctx"]["payload_digest"] != body_digest:
        raise SchemaError(path, "payload digest does not match the body digest")


def _require_profile_sig(block: dict[str, Any], body_digest: str, path: str, profile: str) -> None:
    if profile == "production-128s":
        _require_checkpoint_sig(block, body_digest, path)
        return
    if block["alg"] != "slh-dsa-shake-128f":
        raise SchemaError(path, "test-128f profile requires slh-dsa-shake-128f")
    if block["ctx"]["suite_id"] != "slh-dsa-shake-128f":
        raise SchemaError(path, "test-128f profile requires slh-dsa-shake-128f")
    if block["ctx"]["purpose"] != "CHECKPOINT":
        raise SchemaError(path, "checkpoint signatures use purpose CHECKPOINT")
    if block["ctx"]["payload_digest"] != body_digest:
        raise SchemaError(path, "payload digest does not match the body digest")


def _require_slot_sigs(obj: dict[str, Any]) -> None:
    slot = obj.get("slot_type", "checkpoint")
    profile = obj.get("signing_profile", "production-128s")
    pairs = (
        ("equivocation.evidence.first", obj["first_signature"], obj["first_body_digest"]),
        ("equivocation.evidence.second", obj["second_signature"], obj["second_body_digest"]),
    )
    if slot == "checkpoint":
        for name in ("issuer", "log_namespace", "branch_id", "sequence"):
            if obj[name] is None:
                raise SchemaError(f"equivocation.evidence.{name}", "a checkpoint slot names its coordinate")
        for name in ("subject_ref", "role", "kind"):
            if obj.get(name) is not None:
                raise SchemaError("equivocation.evidence", "observation coordinates belong on an observation slot")
        for path, block, body_digest in pairs:
            _require_profile_sig(block, body_digest, path, profile)
        return
    for name in ("issuer", "log_namespace", "branch_id", "sequence"):
        if obj[name] is not None:
            raise SchemaError(f"equivocation.evidence.{name}", "an observation slot has no checkpoint coordinate")
    for name in ("subject_ref", "role", "kind"):
        if obj.get(name) is None:
            raise SchemaError(f"equivocation.evidence.{name}", "an observation slot names subject, role and kind")
    forced = {"production-128s": "slh-dsa-shake-128s", "test-128f": "slh-dsa-shake-128f"}
    alg = forced[profile] if "signing_profile" in obj else None
    seen: list[str] = []
    for path, block, body_digest in pairs:
        suite = alg if alg is not None else block["alg"]
        if suite not in ("slh-dsa-shake-128s", "slh-dsa-shake-128f"):
            raise SchemaError(path, "observation signatures use slh-dsa-shake-128s or slh-dsa-shake-128f")
        if block["alg"] != suite or block["ctx"]["suite_id"] != suite:
            raise SchemaError(path, "observation signature suite does not match the declared profile")
        if block["ctx"]["purpose"] != "WWAP_ENVELOPE":
            raise SchemaError(path, "observation signatures use purpose WWAP_ENVELOPE")
        if block["ctx"]["payload_digest"] != body_digest:
            raise SchemaError(path, "payload digest does not match the body digest")
        seen.append(block["alg"])
    if seen[0] != seen[1]:
        raise SchemaError("equivocation.evidence", "both signatures must use the same suite")

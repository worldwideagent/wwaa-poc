"""Authority records: signed context, mandates, drafts, gate decisions, policy updates.

Signed-context field names are the fourteen on spec p.443 (research note 03
and appendix B). ``schema`` is a PoC self-description, not one of the fourteen.

The mandate fields are the nineteen in the spec's sketch on p.555. The
``attenuation`` object is the labelled extension from appendix D.5
(``parent_mandate_digest``, ``depth_remaining``, ``issuer_key_id``). The
design brief's nine names are ``MANDATE_ALIASES``, not a second wire form.
``epoch`` maps to ``policy_digest`` because a mandate dies with that digest
when the policy epoch moves (appendix D.7). ``parent_mandate_sig`` maps to a
digest: signatures are randomised and are not an id (review U-06).
"""

from __future__ import annotations

import copy
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_ID, RECORD_TYPES, SIGNATURE_SUITES, SUITES
from wwaa_core.errors import (
    BORDER_REASONS,
    DENY_REASONS,
    POC_REASONS,
    SUBSTATE_REASONS,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.types.checks import require_order, require_successor
from wwaa_core.types.examples import D, H, ex
from wwaa_core.types.model import (
    Record,
    SchemaError,
    amount,
    arr,
    asset,
    boolean,
    const,
    digest,
    enum,
    hexbytes,
    ident,
    index,
    item,
    label,
    obj,
    ref,
    schema_field,
)
from wwaa_core.types.signing import SignPurpose

_ACTIONS = tuple(kind.value for kind in ActionKind)
_SUITES = tuple(SUITES)
_LIMIT_FIELDS = (asset("asset_id"), amount("max_amount"))
_ACTION_LIMIT = (enum("action_kind", _ACTIONS), asset("asset_id"), amount("max_amount"))
_VALIDITY = (
    index("not_before"),
    index("expires_at"),
    digest("writer_fence", null=True),
)
_ATTENUATION = (
    digest("parent_mandate_digest", null=True),
    index("depth_remaining"),
    digest("issuer_key_id"),
)


class SignedContext(Record):
    """What a signer signs: JCS(this object) under the context string ``wwaa-poc/v1``.

    Spec p.443, fourteen fields, plus a PoC ``schema`` constant. ``payload_digest``
    is an object digest (tag of the payload type plus canonical payload bytes),
    not a bare hash. ``purpose`` is a ``SignPurpose``, not an action label.

    ``mandate_digest`` is optional and is not one of the fourteen. It is the
    object digest of the ``auth.mandate`` a dispatch acts under.
    ``authority_id`` is an identifier and cannot carry a digest. Omitting
    ``mandate_digest`` leaves every context that predates it, including this
    example, byte-identical.
    """

    type_id = "signed.context"
    origin = "spec p.443"
    fields = (
        schema_field(type_id),
        const("protocol_id", "wwaa-poc"),
        const("profile_version", "1"),
        enum("suite_id", SIGNATURE_SUITES),
        digest("execution_domain_digest"),
        ident("account_id"),
        index("policy_epoch"),
        ident("authority_id"),
        enum("purpose", tuple(purpose.value for purpose in SignPurpose)),
        ident("audience"),
        ident("operation_id"),
        hexbytes("nonce", min_bytes=16, max_bytes=64),
        obj("validity_and_fence", _VALIDITY),
        digest("keyset_commitment"),
        digest("payload_digest"),
        digest("mandate_digest", optional=True),
    )
    example = ex(
        type_id,
        protocol_id="wwaa-poc",
        profile_version="1",
        suite_id="slh-dsa-shake-128f",
        execution_domain_digest=D(1),
        account_id="acct-a",
        policy_epoch="1",
        authority_id="authority-a",
        purpose="DISPATCH",
        audience="acct-b",
        operation_id="op-1",
        nonce=H(0x22, 16),
        validity_and_fence={"not_before": "10", "expires_at": "20", "writer_fence": None},
        keyset_commitment=D(2),
        payload_digest=D(3),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        fence = obj["validity_and_fence"]
        require_order("signed.context.validity_and_fence", fence["not_before"], fence["expires_at"])


class SignatureBlock(Record):
    """Detached signature over one signed context (spec p.496). ``sig`` is outside every digest."""

    type_id = "signature.block"
    origin = "spec p.496; algorithm id is the PoC suite id, not a liboqs name"
    fields = (
        schema_field(type_id),
        enum("alg", SIGNATURE_SUITES),
        digest("key_id"),
        hexbytes("sig", digest=False),
        ref("ctx", "signed.context"),
    )
    example = ex(
        type_id,
        alg="slh-dsa-shake-128f",
        key_id=D(4),
        sig=H(0x33, 32),
        ctx=copy.deepcopy(SignedContext.example),
    )


def _mandate_fields(type_id: str) -> tuple[Any, ...]:
    return (
        schema_field(type_id),
        ident("mandate_id"),
        ident("principal_id"),
        ident("delegate_id"),
        ident("audience"),
        digest("policy_digest"),
        arr("allowed_actions", item("enum", values=_ACTIONS), min_items=0),
        arr("recipient_rules", item("id"), min_items=0),
        arr("purpose_rules", item("label"), min_items=0),
        arr("data_scope", item("label"), min_items=0),
        digest("procedure_digest", null=True),
        digest("runtime_profile_digest", null=True),
        arr("tool_bindings", item("label"), min_items=0),
        arr("per_asset_limits", obj("_", _LIMIT_FIELDS), min_items=0),
        arr("fee_limits", obj("_", _LIMIT_FIELDS), min_items=0),
        obj(
            "budget_window_and_refund_rule",
            (index("window_epochs"), digest("refund_rule_digest", null=True)),
        ),
        ident("budget_authority_id"),
        digest("challenge_policy", null=True),
        index("expires_at"),
        digest("status_reference", null=True),
        obj("attenuation", _ATTENUATION),
        arr("per_action_limits", obj("_", _ACTION_LIMIT), min_items=0, optional=True),
        digest("delegate_key_id", optional=True),
    )


def _mandate_example(type_id: str, parent: str | None, depth: str) -> dict[str, Any]:
    return ex(
        type_id,
        mandate_id="mandate-1",
        principal_id="acct-a",
        delegate_id="delegate-a",
        audience="aud-1",
        policy_digest=D(8),
        allowed_actions=["DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE"],
        recipient_rules=["acct-b"],
        purpose_rules=["poc:spend"],
        data_scope=["poc:summary"],
        procedure_digest=None,
        runtime_profile_digest=None,
        tool_bindings=[],
        per_asset_limits=[{"asset_id": FIXTURE_ASSET_ID, "max_amount": "600000000"}],
        fee_limits=[{"asset_id": FIXTURE_ASSET_ID, "max_amount": "1000000"}],
        budget_window_and_refund_rule={"window_epochs": "24", "refund_rule_digest": D(5)},
        budget_authority_id="budget-1",
        challenge_policy=D(6),
        expires_at="1000",
        status_reference=D(7),
        attenuation={"parent_mandate_digest": parent, "depth_remaining": depth, "issuer_key_id": D(4)},
    )


# Brief R-032 names, in the brief's order, mapped onto the p.555 wire.
MANDATE_ALIASES: dict[str, str] = {
    "mandate_id": "mandate_id",
    "principal_pubkey_hash": "principal_id",
    "delegate_pubkey_hash": "delegate_id",
    "epoch": "policy_digest",
    "allowed_actions": "allowed_actions",
    "allowed_counterparties": "recipient_rules",
    "max_budget_units": "per_asset_limits",
    "expiry_epoch": "expires_at",
    "parent_mandate_sig": "attenuation.parent_mandate_digest",
}


class Mandate(Record):
    """Root mandate. The nineteen p.555 fields plus the attenuation extension.

    A root has a null ``parent_mandate_digest``. A child is a separate type so
    the two cannot share a digest tag. The cold root signs this record with
    purpose ``ROOT_MANDATE``. Registration is a ``wwap.envelope`` whose
    ``type`` is ``auth.mandate``, whose payload is this record, and whose
    ``att`` holds that signature block. There is no separate registration type.
    Optional ``delegate_key_id``, when present, is the key id of the delegate
    key this mandate is issued to. The gate and the signer bind the mandate
    by that field. The example omits it.
    """

    type_id = "auth.mandate"
    origin = "spec p.555; attenuation is appendix D.5, a PoC extension beyond v5.3"
    fields = _mandate_fields(type_id)
    example = _mandate_example(type_id, None, "2")

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["attenuation"]["parent_mandate_digest"] is not None:
            raise SchemaError("auth.mandate.attenuation.parent_mandate_digest", "a root mandate has no parent")


class ChildMandate(Record):
    """Child mandate: the same nineteen fields, with a non-null parent digest.

    The spec attenuates rights grants (pp.108-109), not client mandates. The
    extension is this PoC's. Subset rules are enforced by the gate, not here.
    Optional ``delegate_key_id``, when present, is the key id of the delegate
    key this mandate is issued to. The gate and the signer bind the mandate
    by that field. The example omits it.
    """

    type_id = "auth.child_mandate"
    origin = "spec p.555 plus appendix D.5; child tag is a PoC split"
    fields = _mandate_fields(type_id)
    example = _mandate_example(type_id, D(20), "1")

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["attenuation"]["parent_mandate_digest"] is None:
            raise SchemaError(
                "auth.child_mandate.attenuation.parent_mandate_digest",
                "a child mandate names its parent digest",
            )


class KeyRecord(Record):
    """Public key record. Its object digest is the key id.

    Review U-07's raw ``suite_id || pk`` preimage is not used; see ``dst.py``.
    Length checks for the real suites live with the crypto package. This record
    only requires non-empty lower-case hex.
    """

    type_id = "key"
    origin = "poc; suite ids from the plan, key id rule simplified from review U-07"
    fields = (
        schema_field(type_id),
        enum("suite_id", _SUITES),
        hexbytes("public_key"),
    )
    example = ex(type_id, suite_id="slh-dsa-shake-128f", public_key=H(0x44, 32))


class Keyset(Record):
    """Keys enrolled at one policy epoch. The keyset commitment is this object's digest."""

    type_id = "keyset"
    origin = "poc; the block-attested keyset named by the plan, spec p.576"
    fields = (
        schema_field(type_id),
        ident("account_id"),
        index("policy_epoch"),
        arr("delegate_key_ids", item("digest"), min_items=0),
        arr("adjudicator_key_ids", item("digest"), min_items=0),
        digest("kem_key_id", null=True),
        digest("cold_root_key_id"),
    )
    example = ex(
        type_id,
        account_id="acct-a",
        policy_epoch="1",
        delegate_key_ids=[D(4)],
        adjudicator_key_ids=[D(21)],
        kem_key_id=D(22),
        cold_root_key_id=D(23),
    )


class AccountPolicyState(Record):
    """Block-attested account policy. Borders read the epoch from here, not from the envelope.

    Spec p.576 and review U-09. ``checkpoint_digest`` names the block that attested it.
    An enrolled account's first policy epoch is 1: genesis writes the update
    from epoch 0 to epoch 1. ``update_digest`` is the digest of the policy
    update that set the current epoch. Omitting it leaves a document that
    predates the field valid.
    """

    type_id = "account.policy_state"
    origin = "spec p.576; checkpoint binding is a PoC field"
    fields = (
        schema_field(type_id),
        ident("account_id"),
        index("policy_epoch"),
        digest("keyset_commitment"),
        digest("active_policy_root"),
        digest("predecessor_update_digest", null=True),
        digest("checkpoint_digest"),
        digest("update_digest", optional=True),
    )
    example = ex(
        type_id,
        account_id="acct-a",
        policy_epoch="1",
        keyset_commitment=D(2),
        active_policy_root=D(24),
        predecessor_update_digest=None,
        checkpoint_digest=D(25),
    )


class DraftIntent(Record):
    """Unsigned draft an application submits. Nine fields; no signature field.

    The notes never list the six model-owned names. This set is the PoC reading
    of reference C3: action, purpose, data scope, recipient, proposed params,
    expiry, plus ``schema``, ``proposal_id`` and ``source_manifest_digest``
    (the node overwrites the last one, appendix Q).

    ``proposed_params`` may also name ``hold_id``, ``amount``,
    ``evidence_digest``, ``disposition_digest`` and ``fault_authority_id``. Omitting
    them leaves a draft that predates those keys valid. The gate refuses a key that the
    action does not use, and compares the others with the record that is to be signed.
    """

    type_id = "draft_intent"
    origin = "spec p.555 shape; the nine names are a PoC reading of reference C3 and appendix Q"
    fields = (
        schema_field(type_id),
        ident("proposal_id"),
        enum("action_kind", _ACTIONS),
        label("purpose"),
        arr("data_scope", item("label"), min_items=0),
        ident("recipient_authority_id"),
        obj(
            "proposed_params",
            (
                digest("term_cid", null=True),
                digest("in_reply_to", null=True),
                ref("app_terms", "app_terms", null=True),
                ident("hold_id", optional=True),
                amount("amount", optional=True),
                digest("evidence_digest", optional=True),
                digest("disposition_digest", optional=True),
                ident("fault_authority_id", optional=True),
            ),
        ),
        index("expires_at"),
        digest("source_manifest_digest"),
    )
    example = ex(
        type_id,
        proposal_id="proposal-1",
        action_kind="PAY_HOLD",
        purpose="poc:spend",
        data_scope=["poc:summary"],
        recipient_authority_id="acct-b",
        proposed_params={"term_cid": D(30), "in_reply_to": None, "app_terms": None},
        expires_at="100",
        source_manifest_digest=D(31),
    )


class ActionIntent(Record):
    """Frozen action intent. No signature field: the signature is a separate block.

    Field set from the spec's sketch on p.555 as recorded in research note 05.
    ``client_profile`` is kept as that sketch writes it.

    ``effect_payload_type`` and ``effect_payload_digest`` name the outbound
    record. Both, or neither. The type is a registered record name. When both
    are present, the signed context's ``payload_digest`` equals
    ``effect_payload_digest``. The example omits both keys.
    """

    type_id = "action_intent"
    origin = "spec p.555"
    fields = (
        schema_field(type_id),
        const("client_profile", "WWAAA-CLIENT/1.0"),
        ident("original_operation_id"),
        ident("principal_id"),
        ident("delegate_id"),
        ident("recipient_authority_id"),
        ident("endpoint_binding"),
        enum("action_kind", _ACTIONS),
        label("purpose"),
        digest("data_scope_digest"),
        digest("payload_digest"),
        digest("procedure_digest", null=True),
        digest("runtime_profile_digest", null=True),
        digest("execution_params_digest"),
        digest("term_cid", null=True),
        digest("prior_binding_digest", null=True),
        arr("all_in_asset_limits", obj("_", _LIMIT_FIELDS), min_items=0),
        digest("source_manifest_digest"),
        ident("audience"),
        hexbytes("nonce", min_bytes=16, max_bytes=64),
        index("expires_at"),
        enum("effect_payload_type", RECORD_TYPES, optional=True),
        digest("effect_payload_digest", optional=True),
    )
    example = ex(
        type_id,
        client_profile="WWAAA-CLIENT/1.0",
        original_operation_id="op-1",
        principal_id="acct-a",
        delegate_id="delegate-a",
        recipient_authority_id="acct-b",
        endpoint_binding="endpoint-1",
        action_kind="PAY_HOLD",
        purpose="poc:spend",
        data_scope_digest=D(32),
        payload_digest=D(33),
        procedure_digest=None,
        runtime_profile_digest=None,
        execution_params_digest=D(34),
        term_cid=D(30),
        prior_binding_digest=None,
        all_in_asset_limits=[{"asset_id": FIXTURE_ASSET_ID, "max_amount": "500000000"}],
        source_manifest_digest=D(31),
        audience="aud-1",
        nonce=H(0x22, 16),
        expires_at="100",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        has_type = "effect_payload_type" in obj
        has_digest = "effect_payload_digest" in obj
        if has_type != has_digest:
            raise SchemaError(
                "action_intent",
                "effect_payload_type and effect_payload_digest are supplied together",
            )


class Authorization(Record):
    """Binds a frozen action intent to a mandate or an owner approval. Spec p.555."""

    type_id = "authorization"
    origin = "spec p.555; binding_kind is a PoC split of mandate_or_approval_binding"
    fields = (
        schema_field(type_id),
        digest("action_intent_digest"),
        enum("binding_kind", ("MANDATE", "APPROVAL")),
        digest("binding_digest"),
    )
    example = ex(
        type_id,
        action_intent_digest=D(35),
        binding_kind="MANDATE",
        binding_digest=D(36),
    )


class DispatchEnvelope(Record):
    """What the node sends to the signer after ALLOW. Spec p.555."""

    type_id = "dispatch.envelope"
    origin = "spec p.555"
    fields = (
        schema_field(type_id),
        digest("action_intent_digest"),
        digest("authorization_digest"),
        arr("reservation_ack_digests", item("digest"), min_items=0),
        digest("policy_fence_digest"),
        index("dispatch_expiry"),
    )
    example = ex(
        type_id,
        action_intent_digest=D(35),
        authorization_digest=D(37),
        reservation_ack_digests=[D(38)],
        policy_fence_digest=D(2),
        dispatch_expiry="20",
    )


class GateDecision(Record):
    """The gate's recorded result. ALLOW carries no reason code and no sub-state.

    An indeterminate primary reason must sit in that sub-state's C1 row.
    """

    type_id = "gate.decision"
    origin = "poc; outcome names from spec pp.110-111, fields from reference C3 §1"
    fields = (
        schema_field(type_id),
        ident("operation_id"),
        enum("decision", tuple(item.value for item in Decision)),
        enum("sub_state", tuple(item.value for item in SubState), null=True),
        arr("reason_codes", item("enum", values=tuple(code.value for code in ReasonCode)), min_items=0),
        enum("stage", tuple(item.value for item in Stage)),
        digest("action_intent_digest"),
        boolean("signer_invoked"),
    )
    example = ex(
        type_id,
        operation_id="op-1",
        decision="ALLOW",
        sub_state=None,
        reason_codes=[],
        stage="DISPATCHED",
        action_intent_digest=D(35),
        signer_invoked=True,
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        decision = obj["decision"]
        reasons = obj["reason_codes"]
        sub = obj["sub_state"]
        if decision == "ALLOW":
            if sub is not None or reasons:
                raise SchemaError("gate.decision", "ALLOW has no sub-state and no reason codes")
            return
        if not reasons:
            raise SchemaError("gate.decision.reason_codes", "a stop names a primary reason")
        primary = ReasonCode(reasons[0])
        if decision == "DENY":
            if sub is not None or primary not in DENY_REASONS | BORDER_REASONS | POC_REASONS:
                raise SchemaError("gate.decision", "DENY reason is not a deny-class code")
            return
        if sub is None or primary not in SUBSTATE_REASONS[SubState(sub)]:
            raise SchemaError("gate.decision", "INDETERMINATE reason does not match its sub-state")


class PolicyUpdate(Record):
    """Cold-root policy update. The new epoch must be the expected epoch plus one.

    Spec p.447 and p.576, appendix D.7. Compare-and-swap is the ledger's job;
    this record is the signed body. The cold root signs it with purpose
    ``POLICY_UPDATE``. ``unresolved_effects_digest`` is optional. The service
    recomputes that digest at compare-and-swap; omitting the key leaves an
    update that predates it valid.
    """

    type_id = "auth.policy_update"
    origin = "spec pp.447, 576; appendix D.7"
    fields = (
        schema_field(type_id),
        ident("account_id"),
        index("expected_policy_epoch"),
        index("policy_epoch"),
        digest("active_policy_root"),
        digest("predecessor_update_digest", null=True),
        digest("keyset_commitment"),
        digest("unresolved_effects_digest", optional=True),
    )
    example = ex(
        type_id,
        account_id="acct-a",
        expected_policy_epoch="1",
        policy_epoch="2",
        active_policy_root=D(40),
        predecessor_update_digest=D(41),
        keyset_commitment=D(2),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        require_successor(
            "auth.policy_update.policy_epoch",
            obj["expected_policy_epoch"],
            obj["policy_epoch"],
        )


class ClientRebind(Record):
    """Rebind an account to a new delegate and writer fence. PoC record for the exit drill.

    The cold root signs it with ``SIGN_POLICY_UPDATE`` (reference C3 §6). It is
    not a second policy-update schema: the payload type distinguishes it.
    ``target_kem_key_id`` names the KEM key of the new client.
    ``mandate_reissue_digest`` names the mandate issued for that client.
    Neither field carries a budget authority, and neither resets one: the
    named mandate keeps the budget authority it already has.
    ``unresolved_effects_digest`` is the same optional digest as on
    ``auth.policy_update``. The service recomputes it at compare-and-swap.
    """

    type_id = "client.rebind"
    origin = "poc extension of spec p.370; signed as SIGN_POLICY_UPDATE"
    fields = (
        schema_field(type_id),
        ident("account_id"),
        index("expected_policy_epoch"),
        index("policy_epoch"),
        digest("new_delegate_key_id"),
        digest("writer_fence"),
        digest("predecessor_update_digest", null=True),
        digest("target_kem_key_id", optional=True),
        digest("mandate_reissue_digest", optional=True),
        digest("unresolved_effects_digest", optional=True),
    )
    example = ex(
        type_id,
        account_id="acct-a",
        expected_policy_epoch="2",
        policy_epoch="3",
        new_delegate_key_id=D(42),
        writer_fence=D(43),
        predecessor_update_digest=D(41),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        require_successor("client.rebind.policy_epoch", obj["expected_policy_epoch"], obj["policy_epoch"])

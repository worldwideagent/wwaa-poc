"""Signer operations, key roles, and the per-key purpose allow-list.

A signer never sees raw bytes to sign. A signing operation carries a canonical
signed-context object, and the context's ``purpose`` must be the one purpose
paired with that operation and present on the key role's allow-list.

``purpose`` here is the signed-context purpose (why this signature exists).
It is not the namespaced action label on a mandate or an action intent.

``CHECKPOINT`` is allow-listed for validator keys. Validators have no socket
in this package; the ledger path uses the same table.

Review U-05 forbade a raw-bytes signing call. ``GRANT_RESTRICTED`` is the
refusal when a socket or a key role does not include the operation: C1 has no
separate "purpose not allow-listed" code, and the key's grant is what is
being exceeded.
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from enum import Enum
from typing import Any

from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types.examples import H, ex
from wwaa_core.types.model import (
    Record,
    arr,
    digest,
    enum,
    hexbytes,
    ident,
    index,
    integer,
    item,
    obj,
    ref,
    schema_field,
)


class SignerOp(Enum):
    """Every socket operation. Which socket accepts which op is in the service modules."""

    SIGN_DISPATCH = "SIGN_DISPATCH"
    SIGN_WWAP_ENVELOPE = "SIGN_WWAP_ENVELOPE"
    SIGN_CHILD_MANDATE = "SIGN_CHILD_MANDATE"
    PREPARE_ROTATION = "PREPARE_ROTATION"
    APPLY_POLICY_UPDATE = "APPLY_POLICY_UPDATE"
    GET_PUBLIC = "GET_PUBLIC"
    GET_STATS = "GET_STATS"
    SIGN_SPINE_DECISION = "SIGN_SPINE_DECISION"
    KEM_DECAPSULATE = "KEM_DECAPSULATE"
    SIGN_ROOT_MANDATE = "SIGN_ROOT_MANDATE"
    SIGN_POLICY_UPDATE = "SIGN_POLICY_UPDATE"
    SIGN_APPROVAL = "SIGN_APPROVAL"


class SignerResult(Enum):
    """Socket result. SIGNED means the operation completed, including a public-key read."""

    SIGNED = "SIGNED"
    REFUSED = "REFUSED"
    INDETERMINATE = "INDETERMINATE"


class KeyRole(Enum):
    """Key roles that have a purpose allow-list. KEM decapsulates and does not sign."""

    DELEGATE = "DELEGATE"
    ADJUDICATOR = "ADJUDICATOR"
    KEM = "KEM"
    COLD_ROOT = "COLD_ROOT"
    VALIDATOR = "VALIDATOR"


class SignPurpose(Enum):
    """Closed purposes that may appear in a signed context."""

    DISPATCH = "DISPATCH"
    WWAP_ENVELOPE = "WWAP_ENVELOPE"
    CHILD_MANDATE = "CHILD_MANDATE"
    POLICY_ACK = "POLICY_ACK"
    SPINE_DECISION = "SPINE_DECISION"
    ROOT_MANDATE = "ROOT_MANDATE"
    POLICY_UPDATE = "POLICY_UPDATE"
    APPROVAL = "APPROVAL"
    CHECKPOINT = "CHECKPOINT"


# Operation -> the one signed-context purpose it may sign. Ops absent here do not sign.
SIGNING_PURPOSE: dict[SignerOp, SignPurpose] = {
    SignerOp.SIGN_DISPATCH: SignPurpose.DISPATCH,
    SignerOp.SIGN_WWAP_ENVELOPE: SignPurpose.WWAP_ENVELOPE,
    SignerOp.SIGN_CHILD_MANDATE: SignPurpose.CHILD_MANDATE,
    SignerOp.APPLY_POLICY_UPDATE: SignPurpose.POLICY_ACK,
    SignerOp.SIGN_SPINE_DECISION: SignPurpose.SPINE_DECISION,
    SignerOp.SIGN_ROOT_MANDATE: SignPurpose.ROOT_MANDATE,
    SignerOp.SIGN_POLICY_UPDATE: SignPurpose.POLICY_UPDATE,
    SignerOp.SIGN_APPROVAL: SignPurpose.APPROVAL,
}

PURPOSE_ALLOWLIST: dict[KeyRole, frozenset[SignPurpose]] = {
    KeyRole.DELEGATE: frozenset(
        {
            SignPurpose.DISPATCH,
            SignPurpose.WWAP_ENVELOPE,
            SignPurpose.CHILD_MANDATE,
            SignPurpose.POLICY_ACK,
        }
    ),
    KeyRole.ADJUDICATOR: frozenset({SignPurpose.SPINE_DECISION}),
    KeyRole.KEM: frozenset(),
    KeyRole.COLD_ROOT: frozenset(
        {SignPurpose.ROOT_MANDATE, SignPurpose.POLICY_UPDATE, SignPurpose.APPROVAL}
    ),
    KeyRole.VALIDATOR: frozenset({SignPurpose.CHECKPOINT}),
}

_EVIDENCE = (
    arr("mandate_chain", item("digest"), min_items=0),
    digest("approval_digest", null=True),
    digest("policy_head_digest", null=True),
)


class SignerRequest(Record):
    """One socket request. ``m`` is a signed context, never raw bytes to sign.

    PoC shape from reference C3 §5: ``{v, req_id, type, m, evidence}``, plus
    ``account_id`` (the cold device is keyed by account) and ``kem_ciphertext``
    for ``KEM_DECAPSULATE`` only. Reference C3's ``SIGN_PROMOTION_APPROVAL``
    is not an operation; a promotion approval is ``SIGN_APPROVAL``.
    """

    type_id = "signer.request"
    origin = "poc, reference C3 §5; evidence shape from appendix D.3"
    fields = (
        schema_field(type_id),
        integer("v", minimum=1, maximum=1),
        ident("req_id"),
        enum("type", tuple(op.value for op in SignerOp)),
        ident("account_id"),
        ref("m", "signed.context", null=True),
        hexbytes("kem_ciphertext", null=True),
        obj("evidence", _EVIDENCE),
    )
    example = ex(
        type_id,
        v=1,
        req_id="req-1",
        type="GET_PUBLIC",
        account_id="acct-a",
        m=None,
        kem_ciphertext=None,
        evidence={"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
    )


class SignerResponse(Record):
    """Socket response. A shared secret is returned only to the node (review U, K2-04).

    The node, not the signer, runs the KDF and AEAD. ``code`` is a reason code
    when the result is not SIGNED, and null when it is.
    """

    type_id = "signer.response"
    origin = "poc, reference C3 §5"
    fields = (
        schema_field(type_id),
        ident("req_id"),
        enum("result", tuple(item.value for item in SignerResult)),
        enum("code", tuple(code.value for code in ReasonCode), null=True),
        digest("key_id", null=True),
        hexbytes("signature", null=True, digest=False),
        index("audit_seq"),
        hexbytes("shared_secret", null=True, digest=False),
        hexbytes("public_key", null=True),
    )
    example = ex(
        type_id,
        req_id="req-1",
        result="SIGNED",
        code=None,
        key_id="s512:" + f"{3:0128x}",
        signature=None,
        audit_seq="0",
        shared_secret=None,
        public_key=H(0x11, 32),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        from wwaa_core.types.model import SchemaError

        signed = obj["result"] == "SIGNED"
        if signed:
            if obj["code"] is not None or obj["key_id"] is None:
                raise SchemaError("signer.response", "SIGNED returns a key id and no reason code")
            if obj["signature"] is None and obj["public_key"] is None and obj["shared_secret"] is None:
                raise SchemaError("signer.response", "SIGNED returns a signature, a public key, or a secret")
            return
        if obj["code"] is None or obj["signature"] is not None or obj["shared_secret"] is not None:
            raise SchemaError("signer.response", "a refusal carries a reason code and no signature or secret")


def admit(allowed: Set[SignerOp], role: KeyRole, request: Mapping[str, Any]) -> dict[str, Any]:
    """Accept a request for this socket and key role, or refuse it.

    Returns the validated request. Does not sign, decapsulate, or read a key.
    A shape error is ``SchemaError``. An operation or purpose the role may
    not perform is ``DecisionError(DENY, GRANT_RESTRICTED)``.
    """
    from wwaa_core.types.model import validate

    body = validate("signer.request", request)
    op = SignerOp(body["type"])
    if op not in allowed:
        raise DecisionError(Decision.DENY, (ReasonCode.GRANT_RESTRICTED,), "operation is not on this socket")
    if op in SIGNING_PURPOSE:
        _admit_signing(op, role, body)
    elif op is SignerOp.KEM_DECAPSULATE:
        if role is not KeyRole.KEM or body["m"] is not None or body["kem_ciphertext"] is None:
            raise DecisionError(
                Decision.DENY,
                (ReasonCode.GRANT_RESTRICTED,),
                "decapsulate takes a ciphertext and no signed context",
            )
    elif body["m"] is not None or body["kem_ciphertext"] is not None:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.GRANT_RESTRICTED,),
            "this operation does not sign and takes no ciphertext",
        )
    return body


def _admit_signing(op: SignerOp, role: KeyRole, body: Mapping[str, Any]) -> None:
    if body["m"] is None or body["kem_ciphertext"] is not None:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.GRANT_RESTRICTED,),
            "a signing operation takes a signed context and no ciphertext",
        )
    expected = SIGNING_PURPOSE[op]
    if body["m"]["purpose"] != expected.value or expected not in PURPOSE_ALLOWLIST[role]:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.GRANT_RESTRICTED,),
            "purpose is not allow-listed for this key",
        )

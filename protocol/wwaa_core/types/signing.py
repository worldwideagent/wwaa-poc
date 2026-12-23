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

import copy
from collections.abc import Mapping, Set
from enum import Enum
from typing import Any

from wwaa_core.actions import is_namespaced_label
from wwaa_core.canonical import CanonicalError, parse_amount
from wwaa_core.dst import RECORD_TYPES, DigestError, digest_text, object_digest, parse_digest_text
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types.examples import D, H, ex
from wwaa_core.types.model import (
    Field,
    Record,
    SchemaError,
    arr,
    boolean,
    digest,
    digest_body,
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
    """Every socket operation. Which socket accepts which op is in the service modules.

    ``SIGN_DISPATCH`` remains registered. Ruling 14 marks it registered, not
    produced, accepted nowhere. ``signing_use.v1.json`` is the note tools read.
    """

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
    """Closed purposes that may appear in a signed context.

    ``DISPATCH`` remains registered. Ruling 14 marks it registered, not
    produced, accepted nowhere. ``signing_use.v1.json`` is the note tools read.
    """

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

# Ruling 14. The names remain in the enums above. Tools read this note and
# assert that no producer emits them.
SIGNING_USE_NOTE = "registered, not produced, accepted nowhere"
NOT_PRODUCED: dict[str, tuple[str, ...]] = {
    "sign_purposes": (SignPurpose.DISPATCH.value,),
    "signer_ops": (SignerOp.SIGN_DISPATCH.value,),
}

_EVIDENCE = (
    arr("mandate_chain", item("digest"), min_items=0),
    digest("approval_digest", null=True),
    digest("policy_head_digest", null=True),
    ref("action_intent", "action_intent", optional=True),
    ref("authorization", "authorization", optional=True),
)
_REQUEST_BODY_MAX = 262144
_EXTENSION_NAMES = (
    "payload_type",
    "payload",
    "recheck_context",
    "envelope",
    "sender_key",
    "policy_update",
    "cold_root_signature",
    "activate_pending_key",
    "new_keyset",
    "approval_code",
    "approval_binding",
    "owner_approval",
    "owner_approval_signature",
)
_ALLOWED_EXTENSIONS: dict[str, frozenset[str]] = {
    "SIGN_DISPATCH": frozenset({"payload_type", "payload", "recheck_context"}),
    "SIGN_WWAP_ENVELOPE": frozenset(
        {"payload_type", "payload", "recheck_context", "owner_approval", "owner_approval_signature"}
    ),
    "SIGN_CHILD_MANDATE": frozenset({"payload_type", "payload", "recheck_context"}),
    "SIGN_SPINE_DECISION": frozenset(
        {"payload_type", "payload", "owner_approval", "owner_approval_signature"}
    ),
    "APPLY_POLICY_UPDATE": frozenset(
        {"policy_update", "cold_root_signature", "activate_pending_key", "new_keyset"}
    ),
    "KEM_DECAPSULATE": frozenset({"envelope", "sender_key"}),
    "PREPARE_ROTATION": frozenset(),
    "GET_PUBLIC": frozenset(),
    "GET_STATS": frozenset(),
    "SIGN_ROOT_MANDATE": frozenset(
        {"approval_code", "approval_binding", "payload_type", "payload"}
    ),
    "SIGN_POLICY_UPDATE": frozenset(
        {"approval_code", "approval_binding", "payload_type", "payload"}
    ),
    "SIGN_APPROVAL": frozenset(
        {"approval_code", "approval_binding", "payload_type", "payload"}
    ),
}
_PAYLOAD_TYPES: dict[str, frozenset[str]] = {
    "SIGN_DISPATCH": frozenset({"dispatch.envelope"}),
    "SIGN_CHILD_MANDATE": frozenset({"auth.child_mandate"}),
    "SIGN_SPINE_DECISION": frozenset({"spine.promotion_decision"}),
    "SIGN_ROOT_MANDATE": frozenset({"auth.mandate"}),
    "SIGN_POLICY_UPDATE": frozenset({"auth.policy_update", "client.rebind"}),
    "SIGN_APPROVAL": frozenset({"spine.owner_approval"}),
}
_POLICY_UPDATE_SCHEMAS = {
    "wwaa-poc/auth.policy_update/1": "auth.policy_update",
    "wwaa-poc/client.rebind/1": "client.rebind",
}
_MANDATE_SCHEMAS = {
    "wwaa-poc/auth.mandate/1": "auth.mandate",
    "wwaa-poc/auth.child_mandate/1": "auth.child_mandate",
}
_RECHECK_KEYS = frozenset(
    {
        "mandate_chain",
        "public_keys",
        "current_epoch",
        "amount",
        "fee_amount",
        "asset_id",
        "action_kind",
        "per_action_limits",
        "observation_history",
    }
)
_HISTORY_MAX = 64
_ENVELOPE_CHAIN_MAX = 64
_ENVELOPE_RECHECK_KEYS = frozenset({"mandate_chain", "public_keys"})
_HISTORY_KEYS = frozenset({"key_id", "term_cid", "observation_slot", "body_digest"})
_HISTORY_REQUIRED = ("key_id", "observation_slot", "body_digest")
_APPROVAL_CODE = r"^[A-Za-z0-9._-]{6,64}$"
# Same closed set as spine.owner_approval.kind. The console calls these approval kinds.
_APPROVAL_KINDS = (
    "MANDATE_ISSUE",
    "PROMOTION_APPROVAL",
    "CLIENT_REBIND",
    "EPOCH_BUMP",
    "ACTION_APPROVAL",
)
_APPROVAL_BINDING = (
    ident("account_id"),
    ident("node_id"),
    enum("kind", _APPROVAL_KINDS),
    digest("payload_digest"),
    digest("binding_digest"),
)


class SignerRequest(Record):
    """One socket request. ``m`` is a signed context, never raw bytes to sign.

    PoC shape from reference C3 §5: ``{v, req_id, type, m, evidence}``, plus
    ``account_id`` (the cold device is keyed by account) and ``kem_ciphertext``
    for ``KEM_DECAPSULATE`` only. Reference C3's ``SIGN_PROMOTION_APPROVAL``
    is not an operation; a promotion approval is ``SIGN_APPROVAL``.

    The optional fields are the ones the signer and cold-device daemons already
    accept, and only on those operations. Omitting them keeps an older request
    valid. The daemon, not this record, still requires a payload or an envelope
    on the operations that bind one. The signed message remains ``m``.

    ``recheck_context.observation_history`` is an optional list of at most 64
    rows. Each row names ``key_id``, ``observation_slot`` and ``body_digest``,
    and may name ``term_cid``. The delegate daemon's durable store is not
    this field.

    On ``SIGN_WWAP_ENVELOPE``, ``evidence.action_intent`` and
    ``evidence.authorization`` are the full records, supplied together, beside
    ``mandate_chain``. The outbound record is ``payload_type`` and ``payload``,
    which this request already carries; a request that includes the evidence
    pair also carries that pair. When the intent names
    ``effect_payload_digest``, it equals ``m.payload_digest`` and the object
    digest of the payload. The example omits the evidence records.

    On ``SIGN_WWAP_ENVELOPE``, ``recheck_context`` carries the signed mandate
    chain and optional ``public_keys``. No other member is accepted.
    ``mandate_chain`` is a list of at most 64 records, the same list cap as
    ``observation_history``. Each record is ``body`` plus ``signature``. The
    body is an ``auth.mandate`` or an ``auth.child_mandate``. The signature
    is a ``signature.block``. ``public_keys`` maps a key id to a ``key``
    record for an intermediate delegate key that is not the cold root. The
    object is capped at 262144 canonical bytes, the same cap as every
    ``recheck_context``. ``evidence.mandate_chain`` remains a list of
    digests. The signer re-derives each of those digests from these bodies
    and refuses on any mismatch. This record does not compare them. The
    published example omits ``recheck_context``.

    On ``SIGN_SPINE_DECISION``, optional ``owner_approval`` is a
    ``spine.owner_approval`` record. It is validated when present, and null
    is allowed. The example omits it. On ``SIGN_WWAP_ENVELOPE`` the same field
    carries the owner's approval of one action, with ``owner_approval_signature``
    beside it and its digest in ``evidence.approval_digest``. It accompanies the
    evidence pair, and the authorization then has the binding kind ``APPROVAL``.
    Other operations refuse the field.

    On ``APPLY_POLICY_UPDATE``, ``new_keyset`` is the keyset whose commitment
    an ``auth.policy_update`` carries. The signer takes the prepared key that
    this keyset names, or remains with its active key if the keyset names that
    one. It refuses the update if the keyset is absent, has another commitment
    or names neither. ``client.rebind`` names its key itself and needs no
    keyset. ``activate_pending_key`` never chooses a key. With it, the signer
    refuses a ``client.rebind`` that names none of its keys.

    On ``SIGN_ROOT_MANDATE``, ``SIGN_POLICY_UPDATE`` and ``SIGN_APPROVAL``,
    optional ``approval_binding`` has exactly ``account_id``, ``node_id``,
    ``kind``, ``payload_digest`` and ``binding_digest``. ``kind`` is an
    owner-console approval kind, the same closed set as
    ``spine.owner_approval.kind``. Null is allowed. Every other operation
    refuses the field. The published example omits it.

    The cold device recomputes ``binding_digest`` under the domain tag
    ``cold.approval_binding``. The preimage is canonical JSON of
    ``account_id``, ``approval_code``, ``kind``, ``node_id`` and
    ``payload_digest``. ``approval_code`` is the request field, not a member
    of this object. The device requires the binding account to equal the
    request account, the binding payload digest to equal the payload object
    digest and ``m.payload_digest``, and the kind to select this operation.
    On ``SIGN_APPROVAL`` the payload kind, the payload node and the context
    audience must equal the binding. The approval-code digest under
    ``cold.approval_code`` is single-use, and so is the binding digest.
    This record does not recompute or compare them.
    ``approval_binding_example`` carries one binding.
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
        enum("payload_type", RECORD_TYPES, optional=True, null=True),
        Field("payload", "opaque", optional=True, null=True, max_bytes=_REQUEST_BODY_MAX),
        Field("recheck_context", "opaque", optional=True, null=True, max_bytes=_REQUEST_BODY_MAX),
        ref("envelope", "wwap.envelope", optional=True, null=True),
        ref("sender_key", "key", optional=True, null=True),
        Field("policy_update", "opaque", optional=True, null=True, max_bytes=_REQUEST_BODY_MAX),
        ref("cold_root_signature", "signature.block", optional=True, null=True),
        boolean("activate_pending_key", optional=True),
        ref("new_keyset", "keyset", optional=True, null=True),
        Field(
            "approval_code",
            "str",
            pattern=_APPROVAL_CODE,
            min_len=6,
            max_len=64,
            optional=True,
            null=True,
        ),
        obj("approval_binding", _APPROVAL_BINDING, optional=True, null=True),
        ref("owner_approval_signature", "signature.block", optional=True, null=True),
        ref("owner_approval", "spine.owner_approval", optional=True, null=True),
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

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        _check_request_extensions(obj)


def envelope_recheck_example() -> dict[str, Any]:
    """One ``SIGN_WWAP_ENVELOPE`` request with a signed mandate and its digest.

    ``evidence.mandate_chain`` holds the object digest of the mandate body.
    The signer re-derives that digest and refuses a mismatch. This record
    accepts the request either way.
    """
    from wwaa_core.types.auth import KeyRecord, Mandate, SignatureBlock, SignedContext

    body = copy.deepcopy(Mandate.example)
    signature = copy.deepcopy(SignatureBlock.example)
    key = copy.deepcopy(KeyRecord.example)
    request = copy.deepcopy(SignerRequest.example)
    request["type"] = SignerOp.SIGN_WWAP_ENVELOPE.value
    request["m"] = copy.deepcopy(SignedContext.example)
    request["m"]["purpose"] = SignPurpose.WWAP_ENVELOPE.value
    request["evidence"] = dict(request["evidence"])
    request["evidence"]["mandate_chain"] = [_record_digest_text("auth.mandate", body)]
    request["recheck_context"] = {
        "mandate_chain": [{"body": body, "signature": signature}],
        "public_keys": {_record_digest_text("key", key): key},
    }
    return request


def approval_binding_example() -> dict[str, Any]:
    """One ``SIGN_ROOT_MANDATE`` request carrying an approval binding.

    ``binding_digest`` is well-formed and is not the digest of the approval
    code. The cold device recomputes that digest. This record accepts either
    value. The published ``signer.request`` example omits the field.
    """
    request = copy.deepcopy(SignerRequest.example)
    request["type"] = SignerOp.SIGN_ROOT_MANDATE.value
    request["approval_code"] = "approve-1"
    request["approval_binding"] = {
        "account_id": "acct-a",
        "node_id": "node-1",
        "kind": "MANDATE_ISSUE",
        "payload_digest": D(94),
        "binding_digest": D(95),
    }
    return request


class SignerStats(Record):
    """Counter snapshot published by an isolated signer socket.

    ``ops`` and ``sockets`` map strings to non-negative integers. ``policy_epoch``
    is an index string. This is the object ``GET_STATS`` puts in
    ``signer.response.stats`` on an isolated signer, without a second schema key.
    """

    type_id = "signer.stats"
    origin = "isolated signer GET_STATS; ruling 11"
    fields = (
        schema_field(type_id),
        integer("accepted_connections", minimum=0),
        integer("op_connections", minimum=0),
        integer("signed_count", minimum=0),
        integer("decapsulated_count", minimum=0),
        integer("refused_count", minimum=0),
        integer("indeterminate_count", minimum=0),
        integer("audit_lines", minimum=0),
        index("policy_epoch"),
        Field("ops", "opaque"),
        Field("sockets", "opaque"),
    )
    example = ex(
        type_id,
        accepted_connections=1,
        op_connections=1,
        signed_count=1,
        decapsulated_count=0,
        refused_count=0,
        indeterminate_count=0,
        audit_lines=0,
        policy_epoch="1",
        ops={"SIGN_DISPATCH": 1},
        sockets={"delegate": 1},
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        obj["ops"] = _count_map(obj["ops"], "signer.stats.ops")
        obj["sockets"] = _count_map(obj["sockets"], "signer.stats.sockets")


class ColdStats(Record):
    """Counter snapshot published by the cold device.

    ``ops`` and ``signatures_by_owner`` map strings to non-negative integers.
    The cold device does not publish decapsulation counters, a policy epoch,
    or a socket map.
    """

    type_id = "cold.stats"
    origin = "cold device GET_STATS; ruling 11"
    fields = (
        schema_field(type_id),
        integer("accepted_connections", minimum=0),
        integer("op_connections", minimum=0),
        integer("signed_count", minimum=0),
        integer("refused_count", minimum=0),
        integer("audit_lines", minimum=0),
        Field("ops", "opaque"),
        Field("signatures_by_owner", "opaque"),
    )
    example = ex(
        type_id,
        accepted_connections=1,
        op_connections=1,
        signed_count=1,
        refused_count=0,
        audit_lines=0,
        ops={},
        signatures_by_owner={"acct-a": 1},
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        obj["ops"] = _count_map(obj["ops"], "cold.stats.ops")
        obj["signatures_by_owner"] = _count_map(obj["signatures_by_owner"], "cold.stats.signatures_by_owner")


class SignerResponse(Record):
    """Socket response. A shared secret is returned only to the node (review U, K2-04).

    The node, not the signer, runs the KDF and AEAD. ``code`` is a reason code
    when the result is not SIGNED, and null when it is. ``stats``, when
    present, is exactly one of ``signer.stats`` (isolated signer) or
    ``cold.stats`` (cold device). A mix of the two shapes is refused.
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
        Field("stats", "opaque", optional=True, max_bytes=_REQUEST_BODY_MAX),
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

        if "stats" in obj:
            obj["stats"] = _one_stats(obj["stats"])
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


_ISOLATED_STATS_MARKERS = frozenset(
    {"decapsulated_count", "indeterminate_count", "policy_epoch", "sockets"}
)
_COLD_STATS_MARKERS = frozenset({"signatures_by_owner"})


def _count_map(value: Any, path: str) -> dict[str, int]:
    if type(value) is not dict:
        raise SchemaError(path, "expected an object")
    out: dict[str, int] = {}
    for key, count in value.items():
        if not isinstance(key, str) or type(count) is not int or count < 0:
            raise SchemaError(path, "expected string keys with non-negative integer values")
        out[key] = count
    return out


def _one_stats(stats: Any) -> dict[str, Any]:
    """Accept exactly one frozen stats shape and return that validated object.

    Daemons send the counter fields without a schema key. A schema key selects
    ``signer.stats`` or ``cold.stats`` directly. Distinctive keys do the same
    selection when the schema key is absent, and the schema key is then left
    off the result so the response matches the daemon object.
    """
    from wwaa_core.types.model import validate

    if type(stats) is not dict:
        raise SchemaError("signer.response.stats", "expected an object")
    schema = stats.get("schema")
    if schema == "wwaa-poc/signer.stats/1":
        return validate("signer.stats", stats)
    if schema == "wwaa-poc/cold.stats/1":
        return validate("cold.stats", stats)
    if schema is not None:
        raise SchemaError("signer.response.stats", "expected signer.stats or cold.stats")
    keys = set(stats)
    isolated = bool(keys & _ISOLATED_STATS_MARKERS)
    cold = bool(keys & _COLD_STATS_MARKERS)
    if isolated == cold:
        raise SchemaError("signer.response.stats", "expected exactly one of signer.stats or cold.stats")
    type_id = "signer.stats" if isolated else "cold.stats"
    validated = validate(type_id, {"schema": f"wwaa-poc/{type_id}/1", **stats})
    del validated["schema"]
    return validated


def _given(obj: Mapping[str, Any], name: str) -> bool:
    return name in obj and obj[name] is not None


def _check_request_extensions(obj: dict[str, Any]) -> None:
    op = obj["type"]
    present = {name for name in _EXTENSION_NAMES if name in obj}
    illegal = sorted(present - _ALLOWED_EXTENSIONS[op])
    if illegal:
        raise SchemaError("signer.request", "unknown fields: " + ", ".join(illegal))
    _check_payload_pair(obj, op)
    if _given(obj, "recheck_context"):
        if op == SignerOp.SIGN_WWAP_ENVELOPE.value:
            obj["recheck_context"] = _check_envelope_recheck(obj["recheck_context"])
        else:
            obj["recheck_context"] = _check_recheck(obj["recheck_context"])
    _check_policy_pair(obj)
    _check_envelope_pair(obj)
    _check_gated_evidence(obj)
    _check_action_approval(obj)


def _check_payload_pair(obj: dict[str, Any], op: str) -> None:
    from wwaa_core.types.model import validate

    if _given(obj, "payload_type") != _given(obj, "payload"):
        raise SchemaError("signer.request", "payload_type and payload are supplied together")
    if not _given(obj, "payload_type"):
        return
    allowed = _PAYLOAD_TYPES.get(op)
    payload_type = obj["payload_type"]
    if allowed is not None and payload_type not in allowed:
        raise SchemaError("signer.request.payload_type", f"{op} does not accept {payload_type}")
    obj["payload"] = validate(payload_type, obj["payload"])


def _check_policy_pair(obj: dict[str, Any]) -> None:
    from wwaa_core.types.model import validate

    if _given(obj, "policy_update") != _given(obj, "cold_root_signature"):
        raise SchemaError(
            "signer.request",
            "policy_update and cold_root_signature are supplied together",
        )
    if not _given(obj, "policy_update"):
        return
    raw = obj["policy_update"]
    schema = raw.get("schema") if type(raw) is dict else None
    type_id = _POLICY_UPDATE_SCHEMAS.get(schema) if isinstance(schema, str) else None
    if type_id is None:
        raise SchemaError(
            "signer.request.policy_update.schema",
            "expected auth.policy_update or client.rebind schema",
        )
    obj["policy_update"] = validate(type_id, raw)


def _check_action_approval(obj: dict[str, Any]) -> None:
    """An approval of an action comes whole: the record, its signature, its digest and the binding."""
    if obj["type"] != SignerOp.SIGN_WWAP_ENVELOPE.value:
        return
    if _given(obj, "owner_approval") != _given(obj, "owner_approval_signature"):
        raise SchemaError(
            "signer.request", "owner_approval and owner_approval_signature are supplied together"
        )
    evidence = obj["evidence"]
    if not _given(obj, "owner_approval"):
        if evidence.get("authorization", {}).get("binding_kind") == "APPROVAL":
            raise SchemaError("signer.request.owner_approval", "an approval binding needs the approval")
        return
    digest_of_record = _record_digest_text("spine.owner_approval", obj["owner_approval"])
    binding = evidence.get("authorization", {})
    if (
        evidence["approval_digest"] != digest_of_record
        or binding.get("binding_kind") != "APPROVAL"
        or binding.get("binding_digest") != digest_of_record
    ):
        raise SchemaError(
            "signer.request.owner_approval", "evidence and authorization must name this approval"
        )


def _record_digest_text(type_id: str, body: dict[str, Any]) -> str:
    return digest_text(object_digest(type_id, digest_body(type_id, body)))


def _check_gated_evidence(obj: dict[str, Any]) -> None:
    """Full intent and authorization beside the mandate chain, on an envelope sign."""
    evidence = obj["evidence"]
    has_intent = "action_intent" in evidence
    has_authorization = "authorization" in evidence
    if has_intent != has_authorization:
        raise SchemaError(
            "signer.request.evidence",
            "action_intent and authorization are supplied together",
        )
    if not has_intent:
        return
    if obj["type"] != SignerOp.SIGN_WWAP_ENVELOPE.value:
        raise SchemaError(
            "signer.request.evidence",
            "action_intent and authorization belong on SIGN_WWAP_ENVELOPE",
        )
    if not _given(obj, "payload_type") or not _given(obj, "payload"):
        raise SchemaError("signer.request", "a gated envelope carries payload_type and payload")
    intent = evidence["action_intent"]
    authorization = evidence["authorization"]
    if authorization["action_intent_digest"] != _record_digest_text("action_intent", intent):
        raise SchemaError(
            "signer.request.evidence.authorization.action_intent_digest",
            "authorization must name the action intent",
        )
    if "effect_payload_digest" not in intent:
        return
    if obj["m"] is not None and obj["m"]["payload_digest"] != intent["effect_payload_digest"]:
        raise SchemaError(
            "signer.request.m.payload_digest",
            "payload_digest must equal effect_payload_digest",
        )
    if intent["effect_payload_type"] != obj["payload_type"]:
        raise SchemaError(
            "signer.request.payload_type",
            "payload_type must equal effect_payload_type",
        )
    if _record_digest_text(obj["payload_type"], obj["payload"]) != intent["effect_payload_digest"]:
        raise SchemaError(
            "signer.request.evidence.action_intent.effect_payload_digest",
            "effect_payload_digest must equal the outbound record",
        )


def _check_envelope_pair(obj: dict[str, Any]) -> None:
    if _given(obj, "envelope") != _given(obj, "sender_key"):
        raise SchemaError("signer.request", "envelope and sender_key are supplied together")
    if _given(obj, "envelope") and obj["envelope"]["type"] != "access.release":
        raise SchemaError("signer.request.envelope.type", "decapsulation requires an access.release envelope")


def _check_envelope_recheck(ctx: dict[str, Any]) -> dict[str, Any]:
    """Signed mandate bodies and intermediate delegate keys, and nothing else."""
    from wwaa_core.types.model import validate

    unknown = sorted(set(ctx) - _ENVELOPE_RECHECK_KEYS)
    if unknown:
        raise SchemaError("signer.request.recheck_context", "unknown fields: " + ", ".join(unknown))
    out: dict[str, Any] = {}
    if "mandate_chain" in ctx and ctx["mandate_chain"] is not None:
        raw_chain = ctx["mandate_chain"]
        if type(raw_chain) is not list or len(raw_chain) > _ENVELOPE_CHAIN_MAX:
            raise SchemaError(
                "signer.request.recheck_context.mandate_chain",
                "expected a list of at most 64 signed mandates",
            )
        validated_chain: list[dict[str, Any]] = []
        for idx, entry in enumerate(raw_chain):
            path = f"signer.request.recheck_context.mandate_chain[{idx}]"
            if type(entry) is not dict or set(entry) != {"body", "signature"}:
                raise SchemaError(path, "expected {body, signature}")
            body = entry["body"]
            if type(body) is not dict:
                raise SchemaError(f"{path}.body", "expected an object")
            mandate_type = _MANDATE_SCHEMAS.get(body.get("schema", ""))
            if mandate_type is None:
                raise SchemaError(f"{path}.body.schema", "expected auth.mandate or auth.child_mandate schema")
            validated_chain.append(
                {"body": validate(mandate_type, body), "signature": validate("signature.block", entry["signature"])}
            )
        out["mandate_chain"] = validated_chain
    if "public_keys" in ctx and ctx["public_keys"] is not None:
        raw_keys = ctx["public_keys"]
        if type(raw_keys) is not dict:
            raise SchemaError("signer.request.recheck_context.public_keys", "expected an object")
        validated_keys: dict[str, dict[str, Any]] = {}
        for key_id, record in raw_keys.items():
            if not isinstance(key_id, str):
                raise SchemaError("signer.request.recheck_context.public_keys", "key ids must be strings")
            validated_keys[key_id] = validate("key", record)
        out["public_keys"] = validated_keys
    return out


def _check_recheck(ctx: dict[str, Any]) -> dict[str, Any]:
    from wwaa_core.types.model import validate

    unknown = sorted(set(ctx) - _RECHECK_KEYS)
    if unknown:
        raise SchemaError("signer.request.recheck_context", "unknown fields: " + ", ".join(unknown))
    out: dict[str, Any] = {}
    if "mandate_chain" in ctx and ctx["mandate_chain"] is not None:
        raw_chain = ctx["mandate_chain"]
        if type(raw_chain) is not list:
            raise SchemaError("signer.request.recheck_context.mandate_chain", "expected a list")
        validated_chain: list[dict[str, Any]] = []
        for idx, entry in enumerate(raw_chain):
            path = f"signer.request.recheck_context.mandate_chain[{idx}]"
            if type(entry) is not dict or set(entry) != {"body", "signature"}:
                raise SchemaError(path, "expected {body, signature}")
            body = entry["body"]
            if type(body) is not dict:
                raise SchemaError(f"{path}.body", "expected an object")
            mandate_type = _MANDATE_SCHEMAS.get(body.get("schema", ""))
            if mandate_type is None:
                raise SchemaError(f"{path}.body.schema", "expected auth.mandate or auth.child_mandate schema")
            validated_chain.append(
                {"body": validate(mandate_type, body), "signature": validate("signature.block", entry["signature"])}
            )
        out["mandate_chain"] = validated_chain
    if "public_keys" in ctx and ctx["public_keys"] is not None:
        raw_keys = ctx["public_keys"]
        if type(raw_keys) is not dict:
            raise SchemaError("signer.request.recheck_context.public_keys", "expected an object")
        validated_keys: dict[str, dict[str, Any]] = {}
        for key_id, record in raw_keys.items():
            if not isinstance(key_id, str):
                raise SchemaError("signer.request.recheck_context.public_keys", "key ids must be strings")
            validated_keys[key_id] = validate("key", record)
        out["public_keys"] = validated_keys
    if "current_epoch" in ctx and ctx["current_epoch"] is not None:
        epoch = ctx["current_epoch"]
        if type(epoch) is not int or epoch < 0:
            raise SchemaError("signer.request.recheck_context.current_epoch", "expected a non-negative integer")
        out["current_epoch"] = epoch
    for amount_field in ("amount", "fee_amount"):
        if amount_field not in ctx or ctx[amount_field] is None:
            continue
        value = ctx[amount_field]
        if type(value) is int and value >= 0:
            out[amount_field] = value
            continue
        if isinstance(value, str):
            try:
                out[amount_field] = parse_amount(value)
            except CanonicalError as exc:
                raise SchemaError(f"signer.request.recheck_context.{amount_field}", str(exc)) from exc
            continue
        raise SchemaError(
            f"signer.request.recheck_context.{amount_field}",
            "expected a non-negative integer or amount string",
        )
    for text_field in ("asset_id", "action_kind"):
        if text_field not in ctx or ctx[text_field] is None:
            continue
        value = ctx[text_field]
        if not isinstance(value, str) or not value:
            raise SchemaError(f"signer.request.recheck_context.{text_field}", "expected a non-empty string")
        out[text_field] = value
    if "per_action_limits" in ctx and ctx["per_action_limits"] is not None:
        raw_limits = ctx["per_action_limits"]
        if type(raw_limits) is not dict:
            raise SchemaError("signer.request.recheck_context.per_action_limits", "expected an object")
        validated_limits: dict[str, list[dict[str, Any]]] = {}
        row_keys = {"action_kind", "asset_id", "max_amount"}
        for digest_key, rows in raw_limits.items():
            if not isinstance(digest_key, str) or type(rows) is not list:
                raise SchemaError(
                    "signer.request.recheck_context.per_action_limits",
                    "expected a digest string mapped to limit rows",
                )
            validated_rows: list[dict[str, Any]] = []
            for row in rows:
                if type(row) is not dict or set(row) != row_keys:
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "each row must carry action_kind, asset_id, max_amount",
                    )
                if not isinstance(row["action_kind"], str) or not isinstance(row["asset_id"], str):
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "action_kind and asset_id must be strings",
                    )
                max_amount = row["max_amount"]
                if not ((type(max_amount) is int and max_amount >= 0) or isinstance(max_amount, str)):
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "max_amount must be a non-negative integer or amount string",
                    )
                if isinstance(max_amount, str):
                    try:
                        parse_amount(max_amount)
                    except CanonicalError as exc:
                        raise SchemaError("signer.request.recheck_context.per_action_limits", str(exc)) from exc
                validated_rows.append(dict(row))
            validated_limits[digest_key] = validated_rows
        out["per_action_limits"] = validated_limits
    if "observation_history" in ctx and ctx["observation_history"] is not None:
        out["observation_history"] = _check_history(ctx["observation_history"])
    return out


def _check_history(rows: Any) -> list[dict[str, Any]]:
    if type(rows) is not list or len(rows) > _HISTORY_MAX:
        raise SchemaError(
            "signer.request.recheck_context.observation_history",
            "expected a list of at most 64 coordinates",
        )
    parsed: list[dict[str, Any]] = []
    for position, row in enumerate(rows):
        path = f"signer.request.recheck_context.observation_history[{position}]"
        if type(row) is not dict:
            raise SchemaError(path, "expected an object")
        unknown = sorted(set(row) - _HISTORY_KEYS)
        if unknown:
            raise SchemaError(path, "unknown fields: " + ", ".join(unknown))
        missing = [name for name in _HISTORY_REQUIRED if name not in row]
        if missing:
            raise SchemaError(path, "missing fields: " + ", ".join(missing))
        entry: dict[str, Any] = {}
        for name in ("key_id", "body_digest"):
            entry[name] = _history_digest(row[name], f"{path}.{name}")
        slot = row["observation_slot"]
        if not isinstance(slot, str) or not is_namespaced_label(slot):
            raise SchemaError(f"{path}.observation_slot", "expected a namespaced label")
        entry["observation_slot"] = slot
        if "term_cid" in row:
            entry["term_cid"] = _history_digest(row["term_cid"], f"{path}.term_cid")
        parsed.append(entry)
    return parsed


def _history_digest(value: Any, path: str) -> str:
    if not isinstance(value, str):
        raise SchemaError(path, "expected a digest string")
    try:
        parse_digest_text(value)
    except DigestError as exc:
        raise SchemaError(path, "expected s512: and 128 lower-case hex characters") from exc
    return value

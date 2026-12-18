"""Amendment 9: approval binding on the cold-device signing operations."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import DOMAIN_TAGS, digest, digest_text, tag_for
from wwaa_core.types import REGISTRY, SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D
from wwaa_core.types.signing import SignerOp, approval_binding_example
from wwaa_core.types.spine import OwnerApproval
from wwaa_services.cold_device.daemon._pending_contract import (
    APPROVAL_BINDING_DOMAIN_TAG,
    compute_approval_binding_digest,
)

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_REQUEST_DIGEST = (
    "s512:0035d2e158a8b64c445c356485d2e36d83d6fe81dbc954ff38802f828437b94d"
    "876833926edea47a93150797752586a71eaea1fdf3d2fcab8f99f2e49ee14cdc"
)
_KINDS = (
    "MANDATE_ISSUE",
    "PROMOTION_APPROVAL",
    "CLIENT_REBIND",
    "EPOCH_BUMP",
    "ACTION_APPROVAL",
)
_COLD_OPS = (
    SignerOp.SIGN_ROOT_MANDATE.value,
    SignerOp.SIGN_POLICY_UPDATE.value,
    SignerOp.SIGN_APPROVAL.value,
)
_CODE = "approve-1"
_ACCOUNT = "acct-a"
_NODE = "node-1"
_KIND = "MANDATE_ISSUE"
_PAYLOAD = D(94)


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def _binding(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "account_id": _ACCOUNT,
        "node_id": _NODE,
        "kind": _KIND,
        "payload_digest": _PAYLOAD,
        "binding_digest": D(95),
    }
    body.update(overrides)
    return body


def _request(op: str, binding: object) -> dict[str, object]:
    request = example_for("signer.request")
    request["type"] = op
    request["approval_binding"] = binding
    return request


def test_published_examples_keep_their_bytes() -> None:
    for type_id in REGISTRY:
        validate(type_id, example_for(type_id))
    assert "approval_binding" not in example_for("signer.request")
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _digest("signed.context") == _CONTEXT_DIGEST
    assert _digest("signer.request") == _REQUEST_DIGEST


def test_domain_tag_and_staged_preimage_match() -> None:
    assert tag_for("cold.approval_binding") == "wwaa-poc/v1/cold.approval_binding"
    assert DOMAIN_TAGS["cold.approval_binding"] == tag_for("cold.approval_binding")
    assert APPROVAL_BINDING_DOMAIN_TAG == tag_for("cold.approval_binding")
    preimage = dumps(
        {
            "account_id": _ACCOUNT,
            "approval_code": _CODE,
            "kind": _KIND,
            "node_id": _NODE,
            "payload_digest": _PAYLOAD,
        }
    )
    assert preimage == (
        b'{"account_id":"acct-a","approval_code":"approve-1","kind":"MANDATE_ISSUE",'
        b'"node_id":"node-1","payload_digest":"' + _PAYLOAD.encode("ascii") + b'"}'
    )
    staged = compute_approval_binding_digest(
        approval_code=_CODE,
        account_id=_ACCOUNT,
        node_id=_NODE,
        kind=_KIND,
        payload_digest=_PAYLOAD,
    )
    assert staged == digest_text(digest(tag_for("cold.approval_binding"), preimage))


def test_kind_is_the_owner_approval_set() -> None:
    field = next(item for item in OwnerApproval.fields if item.name == "kind")
    assert tuple(field.args["values"]) == _KINDS


def test_example_carries_a_binding_the_record_does_not_check() -> None:
    request = approval_binding_example()
    validated = validate("signer.request", request)
    assert validated["type"] == SignerOp.SIGN_ROOT_MANDATE.value
    assert validated["approval_binding"]["kind"] == "MANDATE_ISSUE"
    assert validated["approval_binding"]["binding_digest"] == D(95)
    real = compute_approval_binding_digest(
        approval_code=request["approval_code"],
        account_id=request["approval_binding"]["account_id"],
        node_id=request["approval_binding"]["node_id"],
        kind=request["approval_binding"]["kind"],
        payload_digest=request["approval_binding"]["payload_digest"],
    )
    assert real != D(95)


@pytest.mark.parametrize("op", _COLD_OPS)
def test_each_cold_signing_operation_accepts_a_binding(op: str) -> None:
    validated = validate("signer.request", _request(op, _binding()))
    assert validated["approval_binding"]["account_id"] == _ACCOUNT
    omitted = example_for("signer.request")
    omitted["type"] = op
    assert "approval_binding" not in validate("signer.request", omitted)
    nulled = _request(op, None)
    assert validate("signer.request", nulled)["approval_binding"] is None


def test_a_kind_for_another_operation_still_validates() -> None:
    request = _request(SignerOp.SIGN_ROOT_MANDATE.value, _binding(kind="EPOCH_BUMP"))
    assert validate("signer.request", request)["approval_binding"]["kind"] == "EPOCH_BUMP"


def test_a_binding_without_an_approval_code_still_validates() -> None:
    request = _request(SignerOp.SIGN_APPROVAL.value, _binding(kind="ACTION_APPROVAL"))
    assert "approval_code" not in request
    assert validate("signer.request", request)["approval_binding"]["kind"] == "ACTION_APPROVAL"


@pytest.mark.parametrize(
    "op",
    [
        SignerOp.GET_PUBLIC.value,
        SignerOp.GET_STATS.value,
        SignerOp.SIGN_DISPATCH.value,
        SignerOp.SIGN_WWAP_ENVELOPE.value,
        SignerOp.SIGN_CHILD_MANDATE.value,
        SignerOp.KEM_DECAPSULATE.value,
    ],
)
def test_other_operations_refuse_a_binding(op: str) -> None:
    with pytest.raises(SchemaError, match="unknown fields: approval_binding"):
        validate("signer.request", _request(op, _binding()))


def test_unknown_and_missing_members_are_refused() -> None:
    extra = _binding(approval_code=_CODE)
    with pytest.raises(SchemaError, match="unknown fields: approval_code"):
        validate("signer.request", _request(SignerOp.SIGN_ROOT_MANDATE.value, extra))
    missing = _binding()
    del missing["binding_digest"]
    with pytest.raises(SchemaError, match="missing fields: binding_digest"):
        validate("signer.request", _request(SignerOp.SIGN_POLICY_UPDATE.value, missing))


@pytest.mark.parametrize(
    "member",
    [
        {"account_id": "ACCT"},
        {"node_id": ""},
        {"kind": "PAY_HOLD"},
        {"kind": 1},
        {"payload_digest": "s512:AA"},
        {"binding_digest": "nope"},
        {"account_id": None},
    ],
)
def test_malformed_members_are_refused(member: dict[str, object]) -> None:
    with pytest.raises(SchemaError):
        validate("signer.request", _request(SignerOp.SIGN_ROOT_MANDATE.value, _binding(**member)))

"""Amendment 7: signed mandate chain on an envelope recheck."""

from __future__ import annotations

import pytest
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import REGISTRY, SchemaError, example_for, record_digest, validate
from wwaa_core.types.auth import ChildMandate, SignatureBlock
from wwaa_core.types.examples import D
from wwaa_core.types.signing import KeyRole, SignerOp, admit, envelope_recheck_example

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
_CHAIN_MAX = 64
_RECHECK_MAX_BYTES = 262144


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def test_published_examples_keep_their_bytes() -> None:
    for type_id in REGISTRY:
        validate(type_id, example_for(type_id))
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _digest("signed.context") == _CONTEXT_DIGEST
    assert _digest("signer.request") == _REQUEST_DIGEST
    assert "recheck_context" not in example_for("signer.request")


def test_envelope_recheck_carries_signed_mandates_and_delegate_keys() -> None:
    admitted = admit(
        frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
        KeyRole.DELEGATE,
        envelope_recheck_example(),
    )
    chain = admitted["recheck_context"]["mandate_chain"]
    assert len(chain) == 1
    assert set(chain[0]) == {"body", "signature"}
    assert chain[0]["body"]["schema"] == "wwaa-poc/auth.mandate/1"
    body_digest = digest_text(record_digest("auth.mandate", chain[0]["body"]))
    assert admitted["evidence"]["mandate_chain"] == [body_digest]
    assert len(admitted["recheck_context"]["public_keys"]) == 1
    child = envelope_recheck_example()
    child_body = ChildMandate.example
    child["recheck_context"]["mandate_chain"] = [
        {"body": child_body, "signature": SignatureBlock.example}
    ]
    child["evidence"]["mandate_chain"] = [digest_text(record_digest("auth.child_mandate", child_body))]
    validated = validate("signer.request", child)
    assert validated["recheck_context"]["mandate_chain"][0]["body"]["schema"] == "wwaa-poc/auth.child_mandate/1"


def test_digest_mismatch_passes_the_schema_and_is_a_signer_refusal() -> None:
    """The schema does not compare evidence digests with mandate bodies.

    The signer re-derives each digest and refuses a mismatch with
    ``EVIDENCE_SIGNATURE_INVALID``. That comparison is not this record.
    """
    request = envelope_recheck_example()
    request["evidence"]["mandate_chain"] = [D(99)]
    admitted = admit(
        frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
        KeyRole.DELEGATE,
        request,
    )
    body = admitted["recheck_context"]["mandate_chain"][0]["body"]
    assert digest_text(record_digest("auth.mandate", body)) != admitted["evidence"]["mandate_chain"][0]
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID.value == "EVIDENCE_SIGNATURE_INVALID"


def test_envelope_recheck_refuses_unknown_members_and_honours_the_caps() -> None:
    extra = envelope_recheck_example()
    extra["recheck_context"]["current_epoch"] = 1
    with pytest.raises(SchemaError, match="unknown fields: current_epoch"):
        validate("signer.request", extra)
    named = envelope_recheck_example()
    named["recheck_context"]["amount"] = "1"
    with pytest.raises(SchemaError, match="unknown fields: amount"):
        validate("signer.request", named)
    long_chain = envelope_recheck_example()
    long_chain["recheck_context"]["mandate_chain"] = [{}] * (_CHAIN_MAX + 1)
    with pytest.raises(SchemaError, match="at most 64"):
        validate("signer.request", long_chain)
    wide = envelope_recheck_example()
    wide["recheck_context"] = {"mandate_chain": [], "pad": "a" * _RECHECK_MAX_BYTES}
    with pytest.raises(SchemaError, match="byte cap"):
        validate("signer.request", wide)
    broken_key = envelope_recheck_example()
    broken_key["recheck_context"]["public_keys"] = {"k": {}}
    with pytest.raises(SchemaError):
        validate("signer.request", broken_key)
    dispatch = example_for("signer.request")
    dispatch["type"] = "SIGN_DISPATCH"
    dispatch["m"] = example_for("signed.context")
    dispatch["recheck_context"] = {"current_epoch": 4, "mandate_chain": []}
    assert validate("signer.request", dispatch)["recheck_context"]["current_epoch"] == 4
    public = example_for("signer.request")
    public["recheck_context"] = {"mandate_chain": []}
    with pytest.raises(SchemaError, match="unknown fields: recheck_context"):
        validate("signer.request", public)

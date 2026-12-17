"""Signer and cold-device sockets admit canonical requests and refuse the rest."""

from __future__ import annotations

import pytest
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types import SchemaError, example_for
from wwaa_core.types.signing import KeyRole, SignerOp, SignPurpose
from wwaa_services.cold_device.protocol import COLD_OPS, admit_cold
from wwaa_services.isolated_signer.protocol import (
    ADJUDICATOR_OPS,
    DELEGATE_OPS,
    KEM_OPS,
    admit_adjudicator,
    admit_delegate,
    admit_kem,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
)

pytestmark = pytest.mark.unit


def _request(op: str, purpose: str | None = None, ciphertext: str | None = None) -> dict:
    body = example_for("signer.request")
    body["type"] = op
    body["kem_ciphertext"] = ciphertext
    if purpose is None:
        body["m"] = None
    else:
        ctx = example_for("signed.context")
        ctx["purpose"] = purpose
        body["m"] = ctx
    return body


def test_delegate_admits_a_dispatch_and_the_other_socket_refuses_it() -> None:
    request = _request("SIGN_DISPATCH", SignPurpose.DISPATCH.value)
    assert admit_delegate(request)["type"] == "SIGN_DISPATCH"
    with pytest.raises(DecisionError) as caught:
        admit_adjudicator(request)
    assert caught.value.decision is Decision.DENY
    assert caught.value.reason_codes[0] is ReasonCode.GRANT_RESTRICTED


def test_purpose_must_be_allow_listed_for_the_key() -> None:
    request = _request("SIGN_DISPATCH", SignPurpose.ROOT_MANDATE.value)
    with pytest.raises(DecisionError) as caught:
        admit_delegate(request)
    assert caught.value.reason_codes[0] is ReasonCode.GRANT_RESTRICTED
    cold = _request("SIGN_ROOT_MANDATE", SignPurpose.ROOT_MANDATE.value)
    assert admit_cold(cold)["type"] == "SIGN_ROOT_MANDATE"


def test_kem_takes_a_ciphertext_and_no_signed_context() -> None:
    request = _request("KEM_DECAPSULATE", ciphertext="ab")
    assert admit_kem(request)["kem_ciphertext"] == "ab"
    with pytest.raises(DecisionError) as caught:
        admit_delegate(request)
    assert caught.value.reason_codes[0] is ReasonCode.GRANT_RESTRICTED
    with pytest.raises(DecisionError):
        admit_kem(_request("KEM_DECAPSULATE"))


def test_there_is_no_raw_bytes_field() -> None:
    request = _request("GET_PUBLIC")
    request["raw"] = "aa"
    with pytest.raises(SchemaError):
        admit_delegate(request)


def test_frames_round_trip() -> None:
    encoded = encode_request(_request("GET_PUBLIC"))
    decoded, consumed = decode_request(encoded)
    assert consumed == len(encoded)
    assert decoded["type"] == "GET_PUBLIC"
    encoded = encode_response(example_for("signer.response"))
    decoded, consumed = decode_response(encoded)
    assert consumed == len(encoded)
    assert decoded["result"] == "SIGNED"


def test_public_read_is_on_every_socket_and_approval_is_cold_only() -> None:
    assert SignerOp.GET_PUBLIC in DELEGATE_OPS
    assert SignerOp.GET_PUBLIC in ADJUDICATOR_OPS
    assert SignerOp.GET_PUBLIC in KEM_OPS
    assert SignerOp.GET_PUBLIC in COLD_OPS
    assert SignerOp.SIGN_APPROVAL in COLD_OPS
    assert SignerOp.SIGN_APPROVAL not in DELEGATE_OPS
    assert KeyRole.KEM.value == "KEM"
    assert admit_cold(_request("GET_PUBLIC"))["type"] == "GET_PUBLIC"

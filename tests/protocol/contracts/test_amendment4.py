"""Amendment 4: settle slots, observation subject, mandate budget, ledger principal, evidence bodies."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import SUITES, digest_text
from wwaa_core.types import SchemaError, example_for, record_digest, validate
from wwaa_core.types.commerce import act1_terms_example
from wwaa_core.types.examples import D, H
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.types.signing import KeyRole, SignerOp, admit

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_TERMS_DIGEST = (
    "s512:e9d0a77f16544ddb9a96f671b17ed8e1f36500414c1842c36c2de18093d8335b"
    "29602d8cc994479610148805535a8f586a3c8ef367a216d4a1fc04fceb23441d"
)
_OPEN_DIGEST = (
    "s512:5174ed42664f03cd25bab56ec8a3d69ec1698d3f803a00aef9865c3acc549a6ae"
    "9df382923db30bfbad69079c17a49aa5a32f4f69df8da5b146f890606495ad6"
)
_EVIDENCE_DIGEST = (
    "s512:225a6c724fc5112f3cdfa61329a6a9cf2f659a08698cb8d84e93ae3873bd1e57"
    "98e25a1c7dd6149bc085217c7b7739030d730c90761365e7e165d990984f2d91"
)
_TX_DIGEST = (
    "s512:968cfa6f8172e0dd731db9e260ef98dcf42834d2f9de1eb113d324665b5f9beb"
    "bed92b6af7639022586211997561fac15829007add3f742d464507bcb64cc54e"
)
_CHECKPOINT_BYTES = 918
_STATEMENT_BYTES = 458
_ENVELOPE_CAP = 131072
_SIG_128S = int(SUITES["slh-dsa-shake-128s"]["signature_bytes"])


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def _mandate_digest() -> str:
    return digest_text(record_digest("auth.mandate", example_for("auth.mandate")))


def test_locked_examples_keep_their_digests() -> None:
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _digest("signed.context") == _CONTEXT_DIGEST
    assert _digest("terms") == _TERMS_DIGEST
    assert _digest("ledger.supplement.hold_open") == _OPEN_DIGEST
    assert _digest("equivocation.evidence") == _EVIDENCE_DIGEST
    assert _digest("ledger.transaction") == _TX_DIGEST
    assert "mandate_digest" not in example_for("signed.context")
    assert "settle_slot" not in example_for("terms")["holds"][0]
    assert len(dumps(example_for("ledger.checkpoint"))) == _CHECKPOINT_BYTES
    assert len(dumps(example_for("obs.statement"))) == _STATEMENT_BYTES


def test_settle_slot_must_be_declared_and_may_be_shared() -> None:
    terms = validate("terms", act1_terms_example())
    assert terms["holds"][0]["settle_slot"] == "poc:completion"
    assert terms["holds"][0]["default_action"] == "settle"
    assert "settle_slot" not in terms["holds"][1]
    assert terms["holds"][1]["default_action"] == "release"
    assert terms["holds"][1]["claim_window_epochs"] == "24"
    shared = act1_terms_example()
    shared["holds"][1]["settle_slot"] = "poc:completion"
    both = validate("terms", shared)
    assert both["holds"][0]["settle_slot"] == both["holds"][1]["settle_slot"]
    missing = act1_terms_example()
    missing["holds"][0]["settle_slot"] = "poc:other"
    with pytest.raises(SchemaError, match="observation_slots"):
        validate("terms", missing)
    unlabeled = act1_terms_example()
    unlabeled["holds"][0]["settle_slot"] = "not-a-label"
    with pytest.raises(SchemaError, match="label"):
        validate("terms", unlabeled)


def test_observation_term_cid_agrees_with_subject_ref() -> None:
    statement = example_for("obs.statement")
    assert "term_cid" not in statement
    statement["term_cid"] = statement["subject_ref"]
    assert validate("obs.statement", statement)["term_cid"] == statement["subject_ref"]
    statement["term_cid"] = D(71)
    with pytest.raises(SchemaError, match="subject_ref"):
        validate("obs.statement", statement)


def test_mandate_registers_in_an_envelope_and_a_dispatch_names_it() -> None:
    mandate = example_for("auth.mandate")
    mandate_digest = _mandate_digest()
    context = example_for("signed.context")
    context["purpose"] = "ROOT_MANDATE"
    context["payload_digest"] = mandate_digest
    signature = example_for("signature.block")
    signature["ctx"] = context
    envelope = example_for("wwap.envelope")
    envelope["type"] = "auth.mandate"
    envelope["payload"] = mandate
    envelope["att"] = [signature]
    registered = validate("wwap.envelope", envelope)
    assert registered["type"] == "auth.mandate"
    assert registered["att"][0]["ctx"]["purpose"] == "ROOT_MANDATE"
    assert registered["att"][0]["ctx"]["payload_digest"] == mandate_digest
    request = example_for("signer.request")
    request["type"] = "SIGN_ROOT_MANDATE"
    request["m"] = context
    request["approval_code"] = "approve-1"
    request["payload_type"] = "auth.mandate"
    request["payload"] = mandate
    admitted = admit(frozenset({SignerOp.SIGN_ROOT_MANDATE}), KeyRole.COLD_ROOT, request)
    assert admitted["payload"]["mandate_id"] == "mandate-1"
    dispatch = example_for("signed.context")
    assert len(mandate_digest) > 128
    dispatch["authority_id"] = mandate_digest
    with pytest.raises(SchemaError, match="identifier"):
        validate("signed.context", dispatch)
    dispatch = example_for("signed.context")
    dispatch["mandate_digest"] = mandate_digest
    named = validate("signed.context", dispatch)
    assert named["mandate_digest"] == mandate_digest
    request = example_for("signer.request")
    request["type"] = "SIGN_DISPATCH"
    request["m"] = named
    dispatched = admit(frozenset({SignerOp.SIGN_DISPATCH}), KeyRole.DELEGATE, request)
    assert dispatched["m"]["mandate_digest"] == mandate_digest


def test_hold_open_budget_is_the_mandate_digest() -> None:
    opened = example_for("ledger.supplement.hold_open")
    opened["budget_authority_id"] = _mandate_digest()
    assert validate("ledger.supplement.hold_open", opened)["budget_authority_id"] == _mandate_digest()
    opened["budget_cap"] = "5000000"
    with pytest.raises(SchemaError, match="budget_cap"):
        validate("ledger.supplement.hold_open", opened)
    opened = example_for("ledger.supplement.hold_open")
    opened["budget_authority_id"] = "payer-budget"
    with pytest.raises(SchemaError, match="s512"):
        validate("ledger.supplement.hold_open", opened)
    opened = example_for("ledger.supplement.hold_open")
    opened["asset_id"] = "knc:fixture:wwaa-poc"
    with pytest.raises(SchemaError, match="asset_id"):
        validate("ledger.supplement.hold_open", opened)


def _ledger_tx(op: str, decision: str | None, postings: list[dict[str, object]] | None) -> dict[str, object]:
    body = example_for("ledger.transaction")
    body["op"] = op
    body["principal_id"] = LEDGER_PRINCIPAL
    body["decision_ref"] = decision
    if postings is not None:
        body["postings"] = postings
    return body


def test_ledger_derived_transactions_have_one_byte_shape() -> None:
    assert LEDGER_PRINCIPAL == "ledger-sequencer"
    release = validate("ledger.transaction", _ledger_tx("HOLD_RELEASE", None, None))
    again = validate(
        "ledger.transaction",
        {
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": "tx-1",
            "op": "HOLD_RELEASE",
            "idem_key": "idem-1",
            "principal_id": "ledger-sequencer",
            "payload_digest": D(103),
            "reversal_of": None,
            "decision_ref": None,
            "postings": example_for("ledger.transaction")["postings"],
        },
    )
    assert dumps(release) == dumps(again)
    settled = validate("ledger.transaction", _ledger_tx("HOLD_SETTLE", None, None))
    assert settled["principal_id"] == LEDGER_PRINCIPAL
    assert settled["decision_ref"] is None
    follow = validate("ledger.transaction", _ledger_tx("DECISION_RECORD", D(117), []))
    assert follow["postings"] == []
    assert follow["decision_ref"] == D(117)
    frozen = validate("ledger.transaction", _ledger_tx("BOND_FREEZE", D(117), None))
    assert frozen["op"] == "BOND_FREEZE"
    account = example_for("ledger.transaction")
    account["op"] = "HOLD_SETTLE"
    assert validate("ledger.transaction", account)["principal_id"] == "acct-a"
    refused = _ledger_tx("HOLD_SETTLE", D(117), None)
    with pytest.raises(SchemaError, match="time-limit"):
        validate("ledger.transaction", refused)
    refused = example_for("ledger.transaction")
    refused["op"] = "BOND_SLASH"
    refused["decision_ref"] = D(117)
    with pytest.raises(SchemaError, match="ledger-derived"):
        validate("ledger.transaction", refused)
    refused = _ledger_tx("BOND_UNFREEZE", None, None)
    with pytest.raises(SchemaError, match="decision digest"):
        validate("ledger.transaction", refused)


def _observation_evidence() -> dict[str, object]:
    evidence = example_for("equivocation.evidence")
    evidence["slot_type"] = "observation"
    for name in ("issuer", "log_namespace", "branch_id", "sequence"):
        evidence[name] = None
    evidence["subject_ref"] = D(70)
    evidence["role"] = "poc:observer"
    evidence["kind"] = "poc:mark"
    evidence["observation_slot"] = "poc:alpha"
    for block_name, body_name in (
        ("first_signature", "first_body_digest"),
        ("second_signature", "second_body_digest"),
    ):
        evidence[block_name]["ctx"]["purpose"] = "WWAP_ENVELOPE"
        evidence[block_name]["ctx"]["payload_digest"] = evidence[body_name]
    return evidence


def test_checkpoint_slot_refuses_observation_fields() -> None:
    evidence = example_for("equivocation.evidence")
    evidence["observation_slot"] = "poc:alpha"
    with pytest.raises(SchemaError, match="observation slot"):
        validate("equivocation.evidence", evidence)
    evidence = example_for("equivocation.evidence")
    evidence["term_cid"] = D(30)
    with pytest.raises(SchemaError, match="observation slot"):
        validate("equivocation.evidence", evidence)
    observed = _observation_evidence()
    observed["term_cid"] = D(71)
    with pytest.raises(SchemaError, match="subject_ref"):
        validate("equivocation.evidence", observed)
    observed = _observation_evidence()
    observed["term_cid"] = observed["subject_ref"]
    assert validate("equivocation.evidence", observed)["term_cid"] == D(70)


def _bind(evidence: dict[str, object], first: dict[str, object], second: dict[str, object], type_id: str) -> None:
    first_digest = digest_text(record_digest(type_id, first))
    second_digest = digest_text(record_digest(type_id, second))
    evidence["first_body_digest"] = first_digest
    evidence["second_body_digest"] = second_digest
    evidence["first_signature"]["ctx"]["payload_digest"] = first_digest
    evidence["second_signature"]["ctx"]["payload_digest"] = second_digest


def test_evidence_carries_both_bodies_inside_the_envelope_cap() -> None:
    first = example_for("ledger.checkpoint")
    second = example_for("ledger.checkpoint")
    second["sequence"] = "2"
    evidence = example_for("equivocation.evidence")
    _bind(evidence, first, second, "ledger.checkpoint")
    evidence["first_checkpoint"] = first
    evidence["second_checkpoint"] = second
    carried = validate("equivocation.evidence", evidence)
    assert carried["first_checkpoint"]["sequence"] == "1"
    envelope = example_for("wwap.envelope")
    envelope["type"] = "equivocation.evidence"
    envelope["payload"] = carried
    wrapped = validate("wwap.envelope", envelope)
    assert len(dumps(wrapped["payload"])) <= _ENVELOPE_CAP
    evidence["second_checkpoint"] = example_for("ledger.checkpoint")
    with pytest.raises(SchemaError, match="body digest"):
        validate("equivocation.evidence", evidence)
    half = example_for("equivocation.evidence")
    _bind(half, first, second, "ledger.checkpoint")
    half["first_checkpoint"] = first
    with pytest.raises(SchemaError, match="both"):
        validate("equivocation.evidence", half)
    statement = example_for("obs.statement")
    other = example_for("obs.statement")
    other["observed_at"] = "16"
    observed = _observation_evidence()
    _bind(observed, statement, other, "obs.statement")
    observed["first_statement"] = statement
    observed["second_statement"] = other
    validate("equivocation.evidence", observed)
    observed["first_checkpoint"] = first
    with pytest.raises(SchemaError, match="checkpoint slot"):
        validate("equivocation.evidence", observed)
    wide = example_for("equivocation.evidence")
    fat = example_for("ledger.checkpoint")
    fat["issuer"] = "a" * 128
    fat["log_namespace"] = "b" * 128
    fat["branch_id"] = "c" * 128
    other_fat = example_for("ledger.checkpoint")
    other_fat["issuer"] = "d" * 128
    other_fat["sequence"] = "2"
    _bind(wide, fat, other_fat, "ledger.checkpoint")
    wide["first_checkpoint"] = fat
    wide["second_checkpoint"] = other_fat
    wide["first_signature"]["sig"] = H(0x42, _SIG_128S)
    wide["second_signature"]["sig"] = H(0x43, _SIG_128S)
    wide_body = validate("equivocation.evidence", wide)
    assert _SIG_128S == 7856
    assert len(dumps(wide_body)) <= _ENVELOPE_CAP

"""Amendment 2: payload cap, supplements, terms, slots, tags, stats, policy epoch."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import DOMAIN_TAGS, SUITES, digest_text
from wwaa_core.types import SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D, H

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_SIG_BYTES = int(SUITES["slh-dsa-shake-128f"]["signature_bytes"])
_JOURNAL_TAGS = (
    "ledger.apply-body",
    "ledger.substate.balances",
    "ledger.substate.holds",
    "ledger.substate.bonds",
    "ledger.substate.budgets",
    "ledger.substate.policy",
    "ledger.substate.log",
    "ledger.substate.root",
)
_GENESIS_TAGS = (
    "genesis",
    "execution_domain",
    "genesis.policy_root",
    "genesis.checkpoint_anchor",
    "genesis.acceptance",
)


def _pad(size: int) -> dict[str, str]:
    prefix = len(b'{"pad":""}')
    return {"pad": "a" * (size - prefix)}


def _isolated_stats() -> dict[str, object]:
    body = example_for("signer.stats")
    del body["schema"]
    return body


def _cold_stats() -> dict[str, object]:
    body = example_for("cold.stats")
    del body["schema"]
    return body


def test_checkpoint_example_digest_is_unchanged() -> None:
    example = example_for("ledger.checkpoint")
    assert digest_text(record_digest("ledger.checkpoint", example)) == _CHECKPOINT_DIGEST
    assert example["status"] == "PROPOSED"


def test_cosigned_observation_with_two_128f_signatures_fits_an_envelope() -> None:
    assert _SIG_BYTES == 17088
    observed = example_for("obs.cosigned")
    observed["att"][0]["sig"] = H(0x33, _SIG_BYTES)
    observed["att"][1]["sig"] = H(0x34, _SIG_BYTES)
    assert 65536 < len(dumps(observed)) <= 131072
    envelope = example_for("wwap.envelope")
    envelope["type"] = "obs.cosigned"
    envelope["payload"] = observed
    validated = validate("wwap.envelope", envelope)
    assert len(validated["payload"]["att"][0]["sig"]) // 2 == _SIG_BYTES
    assert len(validated["payload"]["att"][1]["sig"]) // 2 == _SIG_BYTES


def test_envelope_payload_of_131073_bytes_is_refused() -> None:
    envelope = example_for("wwap.envelope")
    envelope["payload"] = _pad(131073)
    assert len(dumps(envelope["payload"])) == 131073
    with pytest.raises(SchemaError, match="byte cap"):
        validate("wwap.envelope", envelope)
    envelope["payload"] = _pad(131072)
    with pytest.raises(SchemaError, match="unknown fields"):
        validate("wwap.envelope", envelope)


def test_hold_open_supplement_requires_a_free_bond_and_a_paired_budget() -> None:
    opened = validate("ledger.supplement.hold_open", example_for("ledger.supplement.hold_open"))
    assert opened["default_action"] == "release"
    assert "budget_cap" not in opened
    opened["budget_authority_id"] = "payer-budget"
    opened["budget_cap"] = "5000000"
    assert validate("ledger.supplement.hold_open", opened)["budget_cap"] == "5000000"
    opened["bond_account"] = "spendable:acct-a"
    with pytest.raises(SchemaError, match="free bond"):
        validate("ledger.supplement.hold_open", opened)
    opened = example_for("ledger.supplement.hold_open")
    opened["budget_cap"] = "1"
    with pytest.raises(SchemaError, match="budget"):
        validate("ledger.supplement.hold_open", opened)
    opened = example_for("ledger.supplement.hold_open")
    opened["budget_authority_id"] = "payer-budget"
    opened["budget_cap"] = "0"
    with pytest.raises(SchemaError, match="positive"):
        validate("ledger.supplement.hold_open", opened)


def test_hold_settle_supplement_takes_fee_and_weights_together() -> None:
    settled = validate("ledger.supplement.hold_settle", example_for("ledger.supplement.hold_settle"))
    assert settled["weights"][0]["weight"] == 1
    bare = {"schema": "wwaa-poc/ledger.supplement.hold_settle/1"}
    assert "fee" not in validate("ledger.supplement.hold_settle", bare)
    settled["weights"] = [
        {
            "beneficiary": "spendable:acct-b",
            "weight": 7000,
            "children": [{"beneficiary": "commons:reserve", "weight": 3000}],
        }
    ]
    nested = validate("ledger.supplement.hold_settle", settled)
    assert nested["weights"][0]["children"][0]["beneficiary"] == "commons:reserve"
    settled["weights"] = [{"beneficiary": "spendable:acct-b", "weight": True}]
    with pytest.raises(SchemaError, match="weight"):
        validate("ledger.supplement.hold_settle", settled)
    half = example_for("ledger.supplement.hold_settle")
    del half["weights"]
    with pytest.raises(SchemaError, match="fee and weights"):
        validate("ledger.supplement.hold_settle", half)


def test_hold_dispose_supplement_names_payee_only_when_the_award_is_nonzero() -> None:
    disposed = validate("ledger.supplement.hold_dispose", example_for("ledger.supplement.hold_dispose"))
    assert disposed["payee_account"] == "spendable:acct-b"
    disposed["payee_principal"] = "0"
    with pytest.raises(SchemaError, match="zero"):
        validate("ledger.supplement.hold_dispose", disposed)
    del disposed["payee_account"]
    assert "payee_account" not in validate("ledger.supplement.hold_dispose", disposed)
    disposed["payee_principal"] = "1"
    with pytest.raises(SchemaError, match="payee_account"):
        validate("ledger.supplement.hold_dispose", disposed)


def test_policy_update_supplement_carries_the_update_body() -> None:
    body = validate("ledger.supplement.policy_update", example_for("ledger.supplement.policy_update"))
    assert body["policy_update"]["schema"] == "wwaa-poc/auth.policy_update/1"
    assert body["checkpoint_digest"] == D(25)


def test_bond_post_supplement_accepts_a_commons_beneficiary() -> None:
    posted = example_for("ledger.supplement.bond_post")
    posted["claimant_account"] = "commons:reserve"
    assert validate("ledger.supplement.bond_post", posted)["claimant_account"] == "commons:reserve"
    claimant_only = {"schema": posted["schema"], "claimant_account": "spendable:acct-b"}
    assert set(validate("ledger.supplement.bond_post", claimant_only)) == {"schema", "claimant_account"}
    posted["response_window_epochs"] = "0"
    with pytest.raises(SchemaError, match="at least 1"):
        validate("ledger.supplement.bond_post", posted)


def test_bond_slash_supplement_restitution_is_optional() -> None:
    slashed = validate("ledger.supplement.bond_slash", example_for("ledger.supplement.bond_slash"))
    assert slashed["restitution"] == "100000000"
    bare = {"schema": "wwaa-poc/ledger.supplement.bond_slash/1"}
    assert "restitution" not in validate("ledger.supplement.bond_slash", bare)


def test_terms_hold_line_defaults_are_omitted_keys() -> None:
    terms = example_for("terms")
    assert dumps(validate("terms", terms)) == dumps(terms)
    assert "default_action" not in terms["holds"][0]
    assert "claim_window_epochs" not in terms["holds"][0]
    terms["holds"][0]["default_action"] = "settle"
    terms["holds"][0]["claim_window_epochs"] = "4"
    line = validate("terms", terms)["holds"][0]
    assert line["default_action"] == "settle"
    assert line["claim_window_epochs"] == "4"
    terms["holds"][0]["default_action"] = "keep"
    with pytest.raises(SchemaError):
        validate("terms", terms)


def test_observation_equivocation_requires_the_observation_slot() -> None:
    evidence = example_for("equivocation.evidence")
    assert dumps(validate("equivocation.evidence", evidence)) == dumps(evidence)
    assert "observation_slot" not in evidence
    evidence["slot_type"] = "observation"
    for name in ("issuer", "log_namespace", "branch_id", "sequence"):
        evidence[name] = None
    evidence["subject_ref"] = D(70)
    evidence["role"] = "poc:observer"
    evidence["kind"] = "poc:mark"
    evidence["observation_slot"] = "poc:alpha"
    for block_name in ("first_signature", "second_signature"):
        evidence[block_name]["ctx"]["purpose"] = "WWAP_ENVELOPE"
        evidence[block_name]["ctx"]["payload_digest"] = evidence[
            "first_body_digest" if block_name == "first_signature" else "second_body_digest"
        ]
    validate("equivocation.evidence", evidence)
    del evidence["observation_slot"]
    with pytest.raises(SchemaError, match="observation_slot"):
        validate("equivocation.evidence", evidence)


def test_journal_and_genesis_digest_tags_are_registered() -> None:
    for name in _JOURNAL_TAGS:
        assert DOMAIN_TAGS[name] == "wwaa-poc/v1/" + name
    for name in _GENESIS_TAGS:
        assert DOMAIN_TAGS[name] == "wwaa-poc/v1/" + name


def test_response_stats_accepts_exactly_one_socket_shape() -> None:
    response = example_for("signer.response")
    assert "stats" not in response
    assert dumps(validate("signer.response", response)) == dumps(response)
    response["stats"] = _isolated_stats()
    assert validate("signer.response", response)["stats"]["sockets"] == {"delegate": 1}
    response["stats"] = example_for("signer.stats")
    assert validate("signer.response", response)["stats"]["schema"] == "wwaa-poc/signer.stats/1"
    response["stats"] = _cold_stats()
    assert validate("signer.response", response)["stats"]["signatures_by_owner"] == {"acct-a": 1}
    mixed = _isolated_stats()
    mixed["signatures_by_owner"] = {"acct-a": 1}
    response["stats"] = mixed
    with pytest.raises(SchemaError, match="exactly one"):
        validate("signer.response", response)
    response["stats"] = _cold_stats()
    response["stats"]["ops"] = {"SIGN_APPROVAL": True}
    with pytest.raises(SchemaError, match="non-negative"):
        validate("signer.response", response)


def test_policy_state_exposes_the_update_digest_and_keeps_the_example() -> None:
    state = example_for("account.policy_state")
    assert state["policy_epoch"] == "1"
    assert dumps(validate("account.policy_state", state)) == dumps(state)
    assert "update_digest" not in validate("account.policy_state", state)
    state["update_digest"] = D(41)
    assert validate("account.policy_state", state)["update_digest"] == D(41)

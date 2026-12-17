"""Terms id: opaque application bytes move the id, protocol fields do not move."""

from __future__ import annotations

import copy

import pytest
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, example_for
from wwaa_core.types.examples import D
from wwaa_core.wwap import acceptance, acceptance_binds, pin, quote, quote_binds

_LINES = [
    {"line_id": "line-1", "label": "poc:base", "amount": "400000000"},
    {"line_id": "line-2", "label": "poc:fee", "amount": "100000000"},
]


def _parts() -> tuple[dict, dict]:
    terms = example_for("terms")
    app_terms = terms.pop("app_terms")
    return terms, app_terms


def _with_body(app_terms: dict, body: dict) -> dict:
    copy_of = copy.deepcopy(app_terms)
    copy_of["body"] = body
    return copy_of


def test_pin_id_is_stable_and_hides_app_terms_from_the_protocol_view() -> None:
    protocol, app_terms = _parts()
    pinned = pin(protocol, app_terms)
    again = pin(copy.deepcopy(protocol), copy.deepcopy(app_terms))
    assert pinned.term_cid == again.term_cid
    assert pinned.term_cid.startswith("s512:")
    assert "app_terms" not in pinned.protocol_view
    assert pinned.protocol_view["price"] == protocol["price"]
    assert pinned.terms["app_terms"]["body"] == app_terms["body"]


def test_any_app_terms_mutation_changes_the_id_and_leaves_protocol_fields() -> None:
    protocol, app_terms = _parts()
    rich = {"alpha": "one", "beta": ["poc:alpha", "poc:beta"], "gamma": {"nested": True}}
    base_app = _with_body(app_terms, rich)
    base = pin(protocol, base_app)
    mutations = [
        _with_body(app_terms, {}),
        _with_body(app_terms, {"domain": "other", "rows": [1, None]}),
        _with_body(app_terms, {"beta": ["poc:beta", "poc:alpha"], "alpha": "one", "gamma": {"nested": True}}),
    ]
    for key in rich:
        body = {name: value for name, value in rich.items() if name != key}
        mutations.append(_with_body(app_terms, body))
    changed_schema = copy.deepcopy(base_app)
    changed_schema["app_schema_cid"] = D(99)
    mutations.append(changed_schema)
    for mutated in mutations:
        pinned = pin(protocol, mutated)
        assert pinned.term_cid != base.term_cid
        assert pinned.protocol_view == base.protocol_view


def test_object_key_order_does_not_change_the_id() -> None:
    protocol, app_terms = _parts()
    first = _with_body(app_terms, {"zeta": "one", "alpha": "two"})
    second = copy.deepcopy(app_terms)
    second["body"] = {"alpha": "two", "zeta": "one"}
    assert pin(protocol, first).term_cid == pin(protocol, second).term_cid


def test_protocol_field_change_moves_the_id_and_the_view() -> None:
    protocol, app_terms = _parts()
    base = pin(protocol, app_terms)
    changed = copy.deepcopy(protocol)
    changed["price"] = "1"
    pinned = pin(changed, app_terms)
    assert pinned.term_cid != base.term_cid
    assert pinned.protocol_view != base.protocol_view
    assert pinned.protocol_view["price"] == "1"
    assert pinned.protocol_view["asset_id"] == base.protocol_view["asset_id"]


def test_ill_typed_app_terms_is_rejected() -> None:
    protocol, app_terms = _parts()
    missing = copy.deepcopy(app_terms)
    del missing["schema"]
    with pytest.raises(SchemaError):
        pin(protocol, missing)
    bad_const = copy.deepcopy(app_terms)
    bad_const["schema"] = "not-a-schema"
    with pytest.raises(SchemaError):
        pin(protocol, bad_const)


def test_pin_source_does_not_read_an_app_terms_field() -> None:
    """The pin function serialises the mapping. It does not subscript a field."""
    from pathlib import Path

    source = (Path(__file__).resolve().parents[3] / "protocol/wwaa_core/wwap/terms.py").read_text(encoding="utf-8")
    function = source.split("def pin(", 1)[1].split("\ndef ", 1)[0]
    assert 'app_terms["' not in function
    assert "app_terms['" not in function
    assert '["body"]' not in function
    assert "['body']" not in function


def test_quote_and_acceptance_bind_the_pinned_id() -> None:
    protocol, app_terms = _parts()
    pinned = pin(protocol, app_terms)
    quoted = quote(
        lines=_LINES,
        total=500_000_000,
        amount_breakdown_digest=D(61),
        term_cid=pinned.term_cid,
        expires_at=80,
    )["payload"]
    accepted = acceptance(
        term_cid=pinned.term_cid,
        quote_payload=quoted,
        action_intent_digest=D(35),
        authorization_digest=D(37),
        dispatch_envelope_digest=D(62),
        max_total=500_000_000,
    )["payload"]
    assert quote_binds(quoted, pinned.term_cid)
    assert not quote_binds(quoted, D(99))
    assert acceptance_binds(accepted, quoted, pinned.term_cid)
    assert not acceptance_binds(accepted, quoted, D(99))
    other_quote = quote(
        lines=_LINES,
        total=500_000_000,
        amount_breakdown_digest=D(61),
        term_cid=pinned.term_cid,
        expires_at=81,
    )["payload"]
    assert quote_binds(other_quote, pinned.term_cid)
    assert not acceptance_binds(accepted, other_quote, pinned.term_cid)


def test_acceptance_refuses_a_quote_for_a_different_terms_id() -> None:
    from wwaa_core.errors import DecisionError

    protocol, app_terms = _parts()
    pinned = pin(protocol, app_terms)
    quoted = quote(
        lines=_LINES,
        total=500_000_000,
        amount_breakdown_digest=D(61),
        term_cid=pinned.term_cid,
        expires_at=80,
    )["payload"]
    with pytest.raises(DecisionError) as caught:
        acceptance(
            term_cid=D(99),
            quote_payload=quoted,
            action_intent_digest=D(35),
            authorization_digest=D(37),
            dispatch_envelope_digest=D(62),
            max_total=500_000_000,
        )
    assert caught.value.decision is Decision.DENY
    assert caught.value.reason_codes[0] is ReasonCode.TERM_CID_MISMATCH

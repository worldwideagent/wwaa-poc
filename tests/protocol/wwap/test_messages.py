"""Unsigned Act 1 constructors, and the library's import boundary."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.examples import D
from wwaa_core.wwap import (
    acceptance,
    completion_attestation,
    discovery_offer,
    discovery_request,
    hold_instruction,
    hold_receipt,
    observation,
    quote,
)

_ROOT = Path(__file__).resolve().parents[3]
_LINES = [
    {"line_id": "line-1", "label": "poc:base", "amount": "400000000"},
    {"line_id": "line-2", "label": "poc:fee", "amount": "100000000"},
]


def _round_trip(envelope: dict) -> dict:
    parsed = loads_strict(dumps(envelope), reject_noncanonical=True)
    return validate("wwap.envelope", parsed)


def test_constructors_return_unsigned_envelopes() -> None:
    quoted = quote(
        lines=_LINES,
        total=500_000_000,
        amount_breakdown_digest=D(61),
        term_cid=D(30),
        expires_at=80,
    )
    bodies = [
        discovery_request(topic_prefix="poc", coarse_scope="poc:summary", max_results=20),
        discovery_offer(
            revision=3,
            topic="poc-offer",
            coarse_scope="poc:summary",
            availability_hint="open",
            app_synopsis={"marker": "poc"},
        ),
        quoted,
        acceptance(
            term_cid=D(30),
            quote_payload=quoted["payload"],
            action_intent_digest=D(35),
            authorization_digest=D(37),
            dispatch_envelope_digest=D(62),
            max_total=500_000_000,
        ),
        hold_instruction(hold_id="hold-1", op="HOLD_RELEASE", amount=400_000_000, basis_digest=D(64)),
        hold_receipt(
            accepted_contract_digest=D(30),
            allocation_digest=D(65),
            status="ACCEPTED",
            finality_basis=D(66),
        ),
        observation(
            subject_ref=D(70),
            role="poc:observer",
            kind="poc:mark",
            observation_slot="poc:alpha",
            observed_at=15,
            measurements_digest=D(71),
        ),
        completion_attestation(
            predicate_digest=D(51),
            inputs_digest=D(72),
            result="SATISFIED",
            authority_id="authority-a",
        ),
    ]
    types = [body["type"] for body in bodies]
    assert types == [
        "route.interest",
        "route.advert",
        "commerce.quote",
        "commerce.acceptance",
        "vouch.instruction",
        "vouch.receipt",
        "obs.statement",
        "completion.attestation",
    ]
    for body in bodies:
        assert body["att"] == []
        assert body["v"] == 1
        assert _round_trip(body)["type"] == body["type"]
        assert _round_trip(body)["payload"] == body["payload"]


_RETIRED_ACCEPTANCE_DIGESTS = (
    "action_intent_digest",
    "authorization_digest",
    "dispatch_envelope_digest",
)


def _quoted() -> dict:
    return quote(
        lines=_LINES,
        total=500_000_000,
        amount_breakdown_digest=D(61),
        term_cid=D(30),
        expires_at=80,
    )


@pytest.mark.xfail(
    reason="CR-WWAP-02: acceptance still requires the retired authorisation digests",
    strict=True,
)
def test_acceptance_omits_retired_authorisation_digests() -> None:
    """An acceptance validates with quote_digest and max_total, and names no authorisation."""
    envelope = acceptance(
        term_cid=D(30),
        quote_payload=_quoted()["payload"],
        max_total=500_000_000,
    )
    payload = envelope["payload"]
    assert validate("commerce.acceptance", payload)["quote_digest"] == payload["quote_digest"]
    for name in _RETIRED_ACCEPTANCE_DIGESTS:
        assert name not in payload


@pytest.mark.xfail(
    reason="CR-WWAP-02: acceptance still takes a retired authorisation digest",
    strict=True,
)
def test_acceptance_rejects_a_retired_authorisation_digest() -> None:
    """A caller that still passes one of the retired digests gets TypeError."""
    quoted = _quoted()["payload"]
    retired = {
        "action_intent_digest": D(35),
        "authorization_digest": D(37),
        "dispatch_envelope_digest": D(62),
    }
    for name, value in retired.items():
        with pytest.raises(TypeError, match=f"unexpected keyword argument '{name}'"):
            acceptance(
                term_cid=D(30),
                quote_payload=quoted,
                max_total=500_000_000,
                **{name: value},
            )


def test_quote_rejects_a_total_that_is_not_the_sum_of_the_lines() -> None:
    with pytest.raises(SchemaError):
        quote(
            lines=[{"line_id": "line-1", "label": "poc:base", "amount": "1"}],
            total=2,
            amount_breakdown_digest=D(61),
            term_cid=D(30),
            expires_at=80,
        )


def test_library_does_not_import_secret_material_or_a_framework() -> None:
    forbidden_roots = {"oqs", "pydantic", "fastapi", "cryptography", "wwaa_ledger"}
    package = _ROOT / "protocol/wwaa_core/wwap"
    files = sorted(package.glob("*.py"))
    assert files
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            modules: list[str] = []
            names: set[str] = set()
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
                names = {alias.name for alias in node.names}
            for module in modules:
                assert module.split(".")[0] not in forbidden_roots
                assert not module.startswith("wwaa_core.crypto_pq.secret")
            assert "kem_decapsulate" not in names
            assert "sign" not in names or not any(module.startswith("wwaa_core.crypto_pq.secret") for module in modules)

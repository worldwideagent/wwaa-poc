"""Cross-check: the contract code against vectors produced by the independent verifier's authors.

`wwaa_core.canonical` and `wwaa_core.dst` were written by one team; the files under
`protocol/schemas/vectors/` were produced by another team that never saw that code (and anchor to
RFC 8785 examples and FIPS 202 SHAKE256 values). Agreement here is evidence that two independent
readings of the same rules give the same bytes. Owner: the integrator.
"""
import json
import pathlib

import pytest
from wwaa_core import canonical, dst

VECTORS = pathlib.Path(__file__).resolve().parents[3] / "protocol" / "schemas" / "vectors"
JCS = json.loads((VECTORS / "jcs.v1.json").read_text(encoding="utf-8"))
DIGEST = json.loads((VECTORS / "digest.v1.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", JCS["valid_cases"], ids=lambda c: c["id"])
def test_canonical_output_matches_independent_vectors(case):
    parsed = canonical.loads_strict(case["input_json"].encode("utf-8"))
    assert canonical.dumps(parsed).hex() == case["expected_canonical_hex"]
    # The canonical form itself must pass the strictest parse.
    again = canonical.loads_strict(bytes.fromhex(case["expected_canonical_hex"]), reject_noncanonical=True)
    assert again == parsed


@pytest.mark.parametrize("case", JCS["invalid_cases"], ids=lambda c: c["id"])
def test_strict_parser_rejects_what_the_independent_parser_rejects(case):
    with pytest.raises(canonical.CanonicalError):
        canonical.loads_strict(bytes.fromhex(case["input_hex"]), reject_noncanonical=bool(case["require_canonical"]))


@pytest.mark.parametrize("case", DIGEST["tagged_cases"], ids=lambda c: c["id"])
def test_tagged_digest_matches_independent_vectors(case):
    out = dst.digest(case["tag"], bytes.fromhex(case["input_hex"]))
    assert out.hex() == case["expected_hex"]
    assert dst.digest_text(out) == case["expected_text"]
    assert dst.parse_digest_text(case["expected_text"]) == out


@pytest.mark.parametrize("case", DIGEST["invalid_text_cases"], ids=lambda c: c["id"])
def test_digest_text_parser_rejects_what_the_independent_parser_rejects(case):
    with pytest.raises(dst.DigestError):
        dst.parse_digest_text(case["text"])

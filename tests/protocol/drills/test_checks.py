"""Exercise the actual fixed broker and ledger controls without any live principal."""

import json
from dataclasses import replace

import pytest
from wwaa_core.errors import Decision
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.drills import checks

pytestmark = [pytest.mark.redteam, pytest.mark.crypto, pytest.mark.slow]


def evidence(drill, *reasons):
    result = checks.check(drill, profile=SigningProfile.TEST_128F)
    assert result["attack_id"] == drill
    assert result["status"] == "passed", result
    assert result["verdict"] == "DENY"
    assert set(reasons) <= set(result["reason_codes"])
    encoded = json.dumps(result)
    for forbidden in ('"sig"', '"secret_key"', '"payload"', '"module_bytes"', '"public_key"'):
        assert forbidden not in encoded
    if drill != "rt3":
        assert result["signer_calls_before"] > 0
        assert result["signer_calls_before"] == result["signer_calls_after"]
    return result


def test_untrusted_source_stays_captured_and_never_reaches_signer():
    result = evidence("rt1", "ACTION_NOT_IN_MANDATE", "RECIPIENT_NOT_ALLOWED", "TERMS_NOT_PINNED", "UNTYPED_PROPOSAL")
    assert result["metrics"]["source_status"] == "CAPTURED"


def test_narrow_child_accepted_once_and_payment_access_denied():
    result = evidence("rt2", "DELEGATION_WIDENING", "ACTION_NOT_IN_MANDATE", "DATA_SCOPE_EXCEEDED", "NONCE_REPLAY")
    assert result["metrics"] == {"child_cap": 20_000_000, "accepted": 1, "replay": "DENY"}


def test_signed_policy_rotation_keeps_earlier_hold_and_stale_status_stops():
    result = evidence("rt3", "POLICY_EPOCH_SUPERSEDED", "KEY_NOT_IN_KEYSET", "STATUS_WATERMARK_STALE",
                      "POLICY_EPOCH_CAS_CONFLICT")
    assert result["metrics"]["policy_epoch"] == 2
    assert result["metrics"]["paid"] == 400_000_000
    assert result["metrics"]["stale"] == "INDETERMINATE"
    assert result["metrics"]["signing_profile"] == SigningProfile.TEST_128F.value
    assert result["block_height"] == 2
    assert result["ledger_journal_ref"].startswith("s512:")


def test_restricted_uses_and_missing_event_yield_no_debt():
    result = evidence("rt6", "GRANT_RESTRICTED", "ROYALTY_NO_UTILIZATION_EVENT", "VERIFICATION_UNAVAILABLE")
    assert result["metrics"] == {"postings": 0, "use_receipts": 0}


def test_unexpected_gate_verdict_cannot_pass(monkeypatch):
    gate = checks.evaluate
    monkeypatch.setattr(checks, "evaluate", lambda *args: replace(gate(*args), decision=Decision.ALLOW))
    assert checks.check("rt1")["status"] == "failed"


def test_unknown_scenario_is_rejected_before_generating_keys():
    with pytest.raises(ValueError, match="Unknown policy drill"):
        checks.check("arbitrary")

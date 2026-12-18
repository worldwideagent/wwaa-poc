"""Unit and planted-failure tests for deploy/smoke/topo_smoke.py validators.

Pure-Python checks that run inside the offline app-test container (no Docker CLI).
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from typing import Any

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _load_smoke():
    path = os.path.join(ROOT, "deploy", "smoke", "topo_smoke.py")
    spec = importlib.util.spec_from_file_location("topo_smoke", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_seed() -> dict[str, Any]:
    with open(os.path.join(ROOT, "deploy", "seed", "seed.v1.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _audit_line(
    seq: int,
    *,
    op: str = "SIGN_GENESIS_ACCEPTANCE",
    account_id: str | None = "acoustic-lab",
    result: str = "SIGNED",
    code: str | None = None,
    peer_uid: int | None = None,
) -> bytes:
    rec = {
        "seq": seq,
        "socket": "cold",
        "peer_uid": peer_uid,
        "req_id": f"genesis-acc-{seq - 1}",
        "op": op,
        "account_id": account_id,
        "key_id": "s512:" + ("a" * 128),
        "purpose": "APPROVAL",
        "payload_digest": "s512:" + ("b" * 128),
        "result": result,
        "code": code,
        "prev_digest": None if seq == 1 else ("s512:" + ("c" * 128)),
        "entry_digest": "s512:" + ("d" * 128),
    }
    return (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _clean_audit_for_seed(seed_doc: dict[str, Any]) -> bytes:
    lines: list[bytes] = []
    seq = 1
    for acc in sorted(seed_doc["royalty_acceptances"], key=lambda a: a["acceptance_id"]):
        for owner in sorted(acc["accepting_accounts"]):
            lines.append(_audit_line(seq, account_id=owner))
            seq += 1
    return b"".join(lines)


def test_smoke_switches_match_round6_policy():
    smoke = _load_smoke()
    assert smoke.ENFORCE_SIGNED_GENESIS_ACCEPTANCES is True
    assert smoke.ENFORCE_LEDGER_WARM_RESTART is False
    assert smoke.ENFORCE_NOMAD_EMPTY_NODE_PAGE is False
    assert smoke.ENFORCE_PUBLISHER_NODE_DISPLAY is False


def test_expected_seed_acceptances_reads_seed_dynamically():
    smoke = _load_smoke()
    seed = _load_seed()
    count, owners = smoke.expected_seed_acceptances(seed)
    expected_from_file = [
        acct
        for entry in seed["royalty_acceptances"]
        for acct in entry["accepting_accounts"]
    ]
    assert count == len(expected_from_file)
    assert sum(owners.values()) == count
    assert set(owners) == set(expected_from_file)

    # Custom seed with 3 acceptances across 2 policies proves nothing hard-codes 2.
    custom_seed = {
        "royalty_acceptances": [
            {"acceptance_id": "a1", "accepting_accounts": ["payee-alpha", "payee-beta"]},
            {"acceptance_id": "a2", "accepting_accounts": ["payee-gamma"]},
        ]
    }
    c3, o3 = smoke.expected_seed_acceptances(custom_seed)
    assert c3 == 3
    assert o3 == {"payee-alpha": 1, "payee-beta": 1, "payee-gamma": 1}

    # Seed declaring zero acceptances.
    c0, o0 = smoke.expected_seed_acceptances({"royalty_acceptances": []})
    assert c0 == 0
    assert o0 == {}


def test_cold_seed_audit_passes_clean_for_real_and_custom_seeds():
    smoke = _load_smoke()
    seed = _load_seed()
    raw = _clean_audit_for_seed(seed)
    ok, detail = smoke.validate_cold_seed_audit(raw, raw, seed)
    assert ok is True, detail
    assert "idle_unchanged=True" in detail

    custom_seed = {
        "royalty_acceptances": [
            {"acceptance_id": "a1", "accepting_accounts": ["payee-alpha", "payee-beta", "payee-gamma"]},
        ]
    }
    raw3 = _clean_audit_for_seed(custom_seed)
    ok3, detail3 = smoke.validate_cold_seed_audit(raw3, raw3, custom_seed)
    assert ok3 is True, detail3
    assert "lines=3" in detail3


def test_cold_seed_audit_fails_on_idle_window_change():
    smoke = _load_smoke()
    seed = _load_seed()
    before = _clean_audit_for_seed(seed)
    after = before + _audit_line(3, op="PEER_UID_REJECTED", account_id=None, result="REFUSED", code="GRANT_RESTRICTED", peer_uid=10006)
    ok, detail = smoke.validate_cold_seed_audit(before, after, seed)
    assert ok is False
    assert "idle window changed" in detail

    # Even a single extra byte (trailing newline) during idle must fail.
    ok_byte, _ = smoke.validate_cold_seed_audit(before, before + b"\n", seed)
    assert ok_byte is False


@pytest.mark.parametrize(
    "extra_op,extra_acct,extra_res,extra_code,extra_uid",
    [
        ("GET_STATS", "sam", "SIGNED", None, 10004),
        ("PEER_UID_REJECTED", None, "REFUSED", "GRANT_RESTRICTED", 10006),
        ("SIGN_APPROVAL", "sam", "SIGNED", None, 10004),
        ("SIGN_GENESIS_ACCEPTANCE", "acoustic-lab", "SIGNED", None, None),
    ],
)
def test_cold_seed_audit_planted_extra_line_of_any_op_fails(
    extra_op: str,
    extra_acct: str | None,
    extra_res: str,
    extra_code: str | None,
    extra_uid: int | None,
):
    smoke = _load_smoke()
    seed = _load_seed()
    raw = _clean_audit_for_seed(seed) + _audit_line(
        3,
        op=extra_op,
        account_id=extra_acct,
        result=extra_res,
        code=extra_code,
        peer_uid=extra_uid,
    )
    ok, _detail = smoke.validate_cold_seed_audit(raw, raw, seed)
    assert ok is False


def test_cold_seed_audit_planted_missing_acceptance_fails():
    smoke = _load_smoke()
    seed = _load_seed()
    # Missing one of the two seed-declared acceptances.
    only_first = _audit_line(1, account_id="acoustic-lab")
    ok, detail = smoke.validate_cold_seed_audit(only_first, only_first, seed)
    assert ok is False
    assert "mismatch" in detail

    # Completely empty audit when seed declares acceptances.
    ok_empty, _ = smoke.validate_cold_seed_audit(b"", b"", seed)
    assert ok_empty is False


def test_cold_seed_audit_planted_owner_not_named_in_seed_fails():
    smoke = _load_smoke()
    seed = _load_seed()
    # Same count (2), but second owner ('sam') is NOT declared as an accepting payee in the seed.
    wrong_owner = _audit_line(1, account_id="acoustic-lab") + _audit_line(2, account_id="sam")
    ok, detail = smoke.validate_cold_seed_audit(wrong_owner, wrong_owner, seed)
    assert ok is False
    assert "not declared in seed" in detail

    # Completely fabricated owner name.
    unknown_owner = _audit_line(1, account_id="acoustic-lab") + _audit_line(2, account_id="mallory")
    ok2, detail2 = smoke.validate_cold_seed_audit(unknown_owner, unknown_owner, seed)
    assert ok2 is False
    assert "mallory" in detail2


def test_cold_stats_after_once_passes_and_catches_planted_drifts():
    smoke = _load_smoke()
    seed = _load_seed()
    clean_stats = {
        "accepted_connections": 1,
        "op_connections": 0,
        "refused_count": 0,
        "audit_lines": 3,
        "signed_count": 2,
        "ops": {"GET_STATS": 1, "SIGN_GENESIS_ACCEPTANCE": 2},
        "signatures_by_owner": {
            "acoustic-lab": 1,
            "alex": 0,
            "hvac-coop": 1,
            "maya": 0,
            "sam": 0,
        },
    }
    ok, detail = smoke.validate_cold_stats_after_once(clean_stats, seed)
    assert ok is True, detail

    # Extra audit line / extra op fails.
    bad_extra = copy.deepcopy(clean_stats)
    bad_extra["audit_lines"] = 4
    bad_extra["ops"]["PEER_UID_REJECTED"] = 1
    assert smoke.validate_cold_stats_after_once(bad_extra, seed)[0] is False

    # Missing acceptance fails.
    bad_missing = copy.deepcopy(clean_stats)
    bad_missing["audit_lines"] = 2
    bad_missing["signed_count"] = 1
    bad_missing["ops"]["SIGN_GENESIS_ACCEPTANCE"] = 1
    bad_missing["signatures_by_owner"]["hvac-coop"] = 0
    assert smoke.validate_cold_stats_after_once(bad_missing, seed)[0] is False

    # Acceptance for unnamed owner fails.
    bad_owner = copy.deepcopy(clean_stats)
    bad_owner["signatures_by_owner"]["hvac-coop"] = 0
    bad_owner["signatures_by_owner"]["sam"] = 1
    assert smoke.validate_cold_stats_after_once(bad_owner, seed)[0] is False

    # Healthcheck connection bump fails.
    bad_conn = copy.deepcopy(clean_stats)
    bad_conn["accepted_connections"] = 2
    assert smoke.validate_cold_stats_after_once(bad_conn, seed)[0] is False


def test_bootstrap_log_and_genesis_signed_acceptances_validators():
    smoke = _load_smoke()
    seed = _load_seed()

    good_log = (
        "liboqs-python faulthandler is disabled\n"
        '{"accounts":9,"bytes":197906,"event":"genesis_written","hooks_enabled":false,'
        '"initial_ops":3,"ok":true,"unsigned_acceptances_allowed":false,"validators":3}\n'
    )
    assert smoke.validate_bootstrap_log(good_log)[0] is True

    refused_log = (
        '{"error":"missing cold-root signature","error_type":"GenesisError",'
        '"event":"genesis_error","ok":false}\n'
    )
    assert smoke.validate_bootstrap_log(refused_log)[0] is False

    unsigned_allowed_log = (
        '{"event":"genesis_written","ok":true,"unsigned_acceptances_allowed":true}\n'
    )
    assert smoke.validate_bootstrap_log(unsigned_allowed_log)[0] is False

    kid1 = "s512:" + ("1" * 128)
    kid2 = "s512:" + ("2" * 128)
    good_g_info = {
        "unsigned_acceptances_allowed": False,
        "acceptances": [
            {
                "acceptance_id": "royalty-accept-1:acoustic-lab",
                "account_id": "acoustic-lab",
                "cold_root_key_id": kid1,
                "has_signature": True,
                "alg": "slh-dsa-shake-128s",
                "key_id": kid1,
                "sig_len": 7856,
            },
            {
                "acceptance_id": "royalty-accept-1:hvac-coop",
                "account_id": "hvac-coop",
                "cold_root_key_id": kid2,
                "has_signature": True,
                "alg": "slh-dsa-shake-128s",
                "key_id": kid2,
                "sig_len": 7856,
            },
        ],
    }
    assert smoke.validate_genesis_signed_acceptances(good_g_info, seed)[0] is True

    unsigned_g = copy.deepcopy(good_g_info)
    unsigned_g["acceptances"][1]["has_signature"] = False
    assert smoke.validate_genesis_signed_acceptances(unsigned_g, seed)[0] is False

    missing_g = copy.deepcopy(good_g_info)
    missing_g["acceptances"].pop()
    assert smoke.validate_genesis_signed_acceptances(missing_g, seed)[0] is False


def test_classify_publisher_node_display_error_matches_only_display_validation():
    smoke = _load_smoke()
    maya_log = "\n".join(
        [
            '{"duration_ms":12.3,"event":"http_request","listener":"api","method":"GET","node_id":"maya-node","path":"/agent/v1/balances","status":500}',
            "ERROR:    Exception in ASGI application",
            "pydantic_core._pydantic_core.ValidationError: 2 validation errors for BalanceEntry",
            "booked_display",
            "  Field required [type=missing, input_value={'account_ref': 'spendable:maya'}, input_type=dict]",
            "live_display",
            "  Field required [type=missing, input_value={'account_ref': 'spendable:maya'}, input_type=dict]",
        ]
    )
    matched, summary = smoke.classify_publisher_node_display_error(502, maya_log)
    assert matched is True
    assert "GET /agent/v1/balances" in summary
    assert "booked_display" in summary
    assert "live_display" in summary

    # Unrelated error must NOT be classified as CR-0D-NODE-02 (stays FAIL).
    other_log = "ERROR: RuntimeError: database locked"
    assert smoke.classify_publisher_node_display_error(502, other_log)[0] is False
    assert smoke.classify_publisher_node_display_error(500, maya_log)[0] is False

"""Tests for seed validation, peer-directory validation, and fixture drift alignment."""

from __future__ import annotations

import copy
import json
import re

import pytest
from wwaa_core.canonical import loads_strict, parse_amount
from wwaa_services.bootstrap.seed import (
    SeedError,
    load_peers,
    load_seed,
    validate_peers,
    validate_seed,
)

from tests.protocol.bootstrap.conftest import (
    ACTS_PATH,
    CAST_PATH,
    GOLDEN_PATH,
    MANIFEST_PATH,
    PEERS_PATH,
    SEED_PATH,
)

APP_DOMAIN_TOKENS = frozenset(
    {
        "booking",
        "bookings",
        "checkin",
        "checkout",
        "cleaning",
        "damage",
        "damages",
        "door",
        "doors",
        "guest",
        "guests",
        "host",
        "hosted",
        "hosting",
        "hosts",
        "listing",
        "listings",
        "night",
        "nightly",
        "nights",
        "openstay",
        "rental",
        "rentals",
        "stay",
        "stayed",
        "staying",
        "stays",
        "turnover",
    }
)


@pytest.mark.unit
def test_seed_v1_is_valid_and_has_no_application_vocabulary() -> None:
    seed = load_seed(SEED_PATH)
    assert seed.version == 1
    assert seed.demo_only is True
    assert seed.validators.threshold == 2
    assert len(seed.validators.ids) == 3

    raw_doc = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    # All protocol-level seed sections outside seeded_procedures remain free of application vocabulary;
    # seeded_procedures carries the byte-exact module strings from scenarios/fixtures/ per Ruling 13.
    generic_doc = {k: v for k, v in raw_doc.items() if k != "seeded_procedures"}
    words = {w.lower() for w in re.findall(r"[A-Za-z]+", json.dumps(generic_doc))}
    leaked = sorted(words & APP_DOMAIN_TOKENS)
    assert not leaked, f"application-domain words found in deploy/seed/seed.v1.json: {leaked}"


@pytest.mark.unit
def test_seed_aligns_with_scenario_fixtures_and_golden_numbers() -> None:
    """Prevent drift between deploy/seed/seed.v1.json and scenarios/fixtures/."""
    seed = load_seed(SEED_PATH)
    cast = json.loads(CAST_PATH.read_text(encoding="utf-8"))["cast"]
    acts = {act["id"]: act for act in json.loads(ACTS_PATH.read_text(encoding="utf-8"))["acts"]}
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))

    cast_by_id = {entry["id"]: entry for entry in cast}
    acct_map = seed.account_map()
    rt_map = seed.runtime_map()

    # Owners and labels match cast.json
    cast_owners = [e for e in cast if e["kind"] == "owner"]
    for owner in cast_owners:
        assert owner["id"] in acct_map, f"owner {owner['id']!r} missing from seed"
        seed_acct = acct_map[owner["id"]]
        assert seed_acct.role == "owner"
        assert seed_acct.label == owner["label"]

    # Payee-only accounts and labels match cast.json
    cast_payees = [e for e in cast if e["kind"] == "payee"]
    for payee in cast_payees:
        assert payee["id"] in acct_map, f"payee {payee['id']!r} missing from seed"
        seed_acct = acct_map[payee["id"]]
        assert seed_acct.role == "payee"
        assert seed_acct.runtime_id is None
        assert seed_acct.label == payee["label"]

    # Standby runtime matches cast.json
    assert "nomad" in rt_map
    assert rt_map["nomad"].label == cast_by_id["nomad"]["label"]
    assert all(acct.runtime_id != "nomad" for acct in seed.accounts)

    # Bond amount matches Act 1 provider_bond and golden bond_schedule
    act1_amounts = acts["act1"]["amounts"]
    assert len(seed.bonds) == 1
    bond = seed.bonds[0]
    assert bond.account_id == "alex"
    assert bond.amount == act1_amounts["provider_bond"]["micro"]
    assert bond.terms["base_amount"] == str(golden["bond_schedule"]["first"])
    assert bond.terms["cap_amount"] == str(golden["bond_schedule"]["second"])

    # Sam's opening balance covers cumulative net costs of Acts 1-3 plus peak lock headroom
    act1_net = parse_amount(acts["act1"]["amounts"]["payer_net_cost"]["micro"])
    act2_net = parse_amount(acts["act2"]["amounts"]["payer_net_cost"]["micro"])
    act3_locked = parse_amount(acts["act3"]["amounts"]["locked"]["micro"])
    assert acct_map["sam"].opening_balance_micro > act1_net + act2_net + act3_locked

    # Royalty acceptance weights & rights match Act 2 fixture
    grant = acts["act2"]["rights_grants"][0]
    assert len(seed.royalty_acceptances) == 1
    acc = seed.royalty_acceptances[0]
    assert acc.publisher_account_id == grant["publisher"]
    assert acc.fee_amount == acts["act2"]["amounts"]["fee"]["micro"]
    assert list(acc.granted_actions) == grant["granted_actions"]
    assert list(acc.denied_rights) == grant["denied_rights"]

    fee_bp = {row.payee_account_id: row.basis_points for row in acc.fee_split}
    assert fee_bp[grant["publisher"]] == grant["royalty_weights"]["publisher"]
    assert fee_bp[acc.pool_account_id] == grant["royalty_weights"]["upstream"]
    assert fee_bp["commons:reserve"] == grant["royalty_weights"]["commons"]

    pool_bp = {row.payee_account_id: row.basis_points for row in acc.pool_split}
    assert pool_bp == grant["upstream_weights"]
    assert set(acc.accepting_accounts) == set(grant["upstream_weights"])

    # Red-team second delegate matches cast.json ("k-old")
    assert len(seed.extra_delegates) == 1
    assert seed.extra_delegates[0].key_name == cast_by_id["k-old"]["id"] == "k-old"

    # Seeded publisher procedure matches scenarios/fixtures/ byte for byte (Ruling 13)
    strings = json.loads((CAST_PATH.parent / "strings.json").read_text(encoding="utf-8"))["strings"]
    assert len(seed.seeded_procedures) == 1
    sproc = seed.seeded_procedures[0]
    assert sproc.procedure_id == grant["id"]
    assert sproc.revision_num == 1
    assert sproc.publisher_account_id == grant["publisher"]
    assert sproc.payload["module_title"] == strings["module_title"]
    assert sproc.payload["module_address"] == strings["module_address"]
    assert sproc.payload["fee_amount"] == acts["act2"]["amounts"]["fee"]["micro"]
    assert dict(sproc.payload["upstream_weights"]) == grant["upstream_weights"]


@pytest.mark.unit
def test_peers_v1_matches_services_manifest() -> None:
    peers = load_peers(PEERS_PATH)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    prefix = manifest["prefix"]["default"]
    services = manifest["services"]

    for node_id, ep in peers.nodes.items():
        svc = services[node_id]
        mesh_ep = next(item for item in svc["endpoints"] if item["network"] == "mesh")
        assert ep.address == f"{prefix}.{mesh_ep['octet']}"
        assert ep.port == mesh_ep["listeners"][0]["port"]

    seq_svc = services[peers.sequencer.node_id]
    seq_mesh = next(item for item in seq_svc["endpoints"] if item["network"] == "mesh")
    assert peers.sequencer.address == f"{prefix}.{seq_mesh['octet']}"
    assert peers.sequencer.port == seq_mesh["listeners"][0]["port"]

    for val_id, ep in peers.validators.items():
        svc = services[val_id]
        led_ep = next(item for item in svc["endpoints"] if item["network"] == "ledger")
        assert ep.address == f"{prefix}.{led_ep['octet']}"
        assert ep.port == led_ep["listeners"][0]["port"]


@pytest.mark.unit
def test_seed_validator_rejects_bad_inputs() -> None:
    base = loads_strict(SEED_PATH.read_bytes(), reject_noncanonical=False)

    # Extra unknown top-level field
    bad = copy.deepcopy(base)
    bad["unexpected"] = 1
    with pytest.raises(SeedError, match="unexpected"):
        validate_seed(bad)

    # Bond exceeding opening balance
    bad = copy.deepcopy(base)
    bad["bonds"][0]["amount"] = "999000000"
    with pytest.raises(SeedError, match="exceed"):
        validate_seed(bad)

    # Basis points not summing to 10000
    bad = copy.deepcopy(base)
    bad["royalty_acceptances"][0]["fee_split"][0]["basis_points"] = 6999
    with pytest.raises(SeedError, match="10000"):
        validate_seed(bad)

    # Unknown runtime on owner
    bad = copy.deepcopy(base)
    bad["accounts"][0]["runtime_id"] = "no-such-runtime"
    with pytest.raises(SeedError, match="unknown runtime"):
        validate_seed(bad)

    # Payee binding a runtime
    bad = copy.deepcopy(base)
    payee = next(a for a in bad["accounts"] if a["role"] == "payee")
    payee["runtime_id"] = "nomad"
    with pytest.raises(SeedError, match="payee-only"):
        validate_seed(bad)

    # Floats rejected in bytes input
    with pytest.raises(SeedError):
        validate_seed(b'{"schema":"wwaa-poc/seed/1","version":1.0}')


@pytest.mark.unit
def test_peers_validator_refuses_wildcard_and_bad_ports() -> None:
    base = loads_strict(PEERS_PATH.read_bytes(), reject_noncanonical=False)

    for wildcard in ("0.0.0.0", "::", "*"):
        bad = copy.deepcopy(base)
        bad["sequencer"]["address"] = wildcard
        with pytest.raises(SeedError, match="wildcard|invalid"):
            validate_peers(bad)

    bad = copy.deepcopy(base)
    bad["sequencer"]["port"] = 70000
    with pytest.raises(SeedError, match="integer"):
        validate_peers(bad)

    bad = copy.deepcopy(base)
    bad["extra"] = {}
    with pytest.raises(SeedError, match="unexpected"):
        validate_peers(bad)

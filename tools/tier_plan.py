#!/usr/bin/env python3
"""Select the slow test tier from a tools/tier_measure.py measurement file.

Host-side tool: Python 3.9 standard library only. The planning functions are pure so they can
be tested in a container without docker.
"""
import argparse
import datetime
import glob
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(ROOT, "tests", "tiers.json")

# Patterns use shell-style '*' wildcards. Brackets and spaces in pytest ids are literal.
ALWAYS_FAST_PATTERNS = [
    "tests/boundary/static/*",
    "tests/protocol/crypto/test_kat_fips205.py::*",
    "tests/verify2/test_digest.py::test_shake256_fips202_vectors",
    "tests/verify2/test_digest.py::test_tagged_digest_vectors",
    "tests/verify2/test_digest.py::test_invalid_s512_text_vectors",
    "tests/verify2/test_jcs.py::test_jcs_valid_vectors",
    "tests/verify2/test_jcs.py::test_jcs_invalid_vectors",
    "tests/verify2/test_merkle.py::test_merkle_vectors",
    "tests/verify2/test_slhdsa.py::test_acvp_fips205_sigver_vectors",
    "tests/verify2/test_slhdsa.py::test_tampered_signature_wrong_context_wrong_length_and_truncated_rejected*",
    "tests/protocol/chain/test_merkle.py::test_independent_merkle_vectors_reproduced_exactly*",
    "tests/protocol/chain/test_merkle.py::test_odd_node_promotion_never_duplicates_last_leaf",
    "tests/protocol/crypto/test_signatures.py::test_roundtrip_128s",
    "tests/protocol/crypto/test_signatures.py::test_tamper_all_paths_128s",
    "tests/protocol/crypto/test_signatures.py::test_roundtrip_128f",
    "tests/protocol/crypto/test_signatures.py::test_tamper_all_paths_128f",
    "tests/protocol/crypto/test_sealed.py::test_frodokem_roundtrip_and_exact_sizes",
    "tests/protocol/crypto/test_sealed.py::test_sealed_box_tamper_all_paths",
    "tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[allow_standard_pay_hold]",
    "tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[deny_untyped_extra_field]",
    "tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[indet_watermark_missing]",
    "tests/protocol/signer/test_isolated_signer.py::test_real_gate_to_signer_chain_and_real_hook_refusals",
    "tests/protocol/money/test_golden_numbers.py::test_act_one",
    "tests/protocol/chain/test_checkpoint.py::test_chain_verifies_from_genesis_and_rechecks_roots",
    "tests/protocol/chain/test_checkpoint.py::test_flipping_every_field_of_every_block_breaks_at_that_block",
    "tests/protocol/wwap/test_envelope.py::test_replay_is_rejected_and_keeps_the_first_admission",
    "tests/protocol/wwap/test_envelope.py::test_expired_and_early_do_not_consume_the_nonce",
    "tests/protocol/wwap/test_envelope.py::test_fresh_snapshot_with_a_newer_epoch_is_superseded",
    "tests/apps/openstay_host/test_screens.py::test_hostile_counterparty_text_is_escaped_and_inert",
    "tests/apps/openstay_host/test_forms.py::test_listing_post_accepts_public_origin_and_refuses_null_or_other_origins",
    "tests/apps/wwaaa_client/test_screens.py::test_hostile_listing_is_text_under_the_unverified_label",
    "tests/apps/wwaaa_client/test_forms.py::test_search_form_accepts_only_the_public_origin",
    "tests/apps/nomad_client/test_security_and_boundaries.py::test_hostile_text_and_injection_sentence_render_escaped_and_inert",
    "tests/apps/nomad_client/test_screens_and_flows.py::test_state_changing_forms_enforce_origin_and_csrf*",
    "tests/apps/turnover_oracle/test_ui.py::test_hostile_counterparty_text_renders_escaped_and_inert",
    "tests/apps/turnover_oracle/test_ui.py::test_csrf_and_origin_ruling6_in_standalone_mode",
    "tests/protocol/owner_console/test_security_and_hostile.py::test_hostile_text_fixture_leaves_card_structure_byte_identical_and_excludes_unreturned_data*",
    "tests/protocol/owner_console/test_security_and_hostile.py::test_origin_null_missing_and_foreign_refused_same_origin_accepted*",
    "tests/protocol/contracts/test_schema_drift.py::test_schema_files_match_the_exporter",
    "tests/protocol/api_contract/test_openapi_contract.py::test_snapshot_matches_live_export_byte_for_byte",
    "tests/protocol/api_contract/test_openapi_contract.py::test_live_route_table_equals_snapshot_exactly",
    "tests/protocol/service_contracts/test_snapshots_and_boundaries.py::test_service_snapshot_matches_live_export_and_route_table*",
    "tests/protocol/ledger_service/test_policy_gate_clock_routes.py::test_live_route_tables_match_snapshots_and_security_invariants*",
    "tests/sdk/test_boundaries_and_snapshot.py::test_sdk_openapi_snapshot_copy_equals_protocol_snapshot_byte_for_byte",
    "tests/sdk/test_boundaries_and_snapshot.py::test_sdk_covers_every_operation_id_in_snapshot",
]


class PlanningError(Exception):
    pass


def matches_pattern(node_id, pattern):
    """Match only '*' as a wildcard; pytest brackets remain literal."""
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), node_id) is not None


def is_always_fast(node_id, patterns=ALWAYS_FAST_PATTERNS):
    return any(matches_pattern(node_id, pattern) for pattern in patterns)


def family_key(node_id):
    if node_id.endswith("]") and "[" in node_id.split("::", 1)[-1]:
        return node_id.split("[", 1)[0]
    return node_id


def file_key(node_id):
    return node_id.split("::", 1)[0]


# tools/test_all.py starts each package's containers twice in the fast tier: a collect-only pass
# that checks the slow list is current, then the run itself.
FAST_TIER_CONTAINER_RUNS = 2


def start_seconds(container_count, start_cost):
    return container_count * FAST_TIER_CONTAINER_RUNS * start_cost


def runner_cost(package_plan, start_cost):
    """The cost the planner packed for one tests/tiers.json package entry; test_all orders by it."""
    return package_plan["fast_total_seconds"] + start_seconds(package_plan.get("container_count", 1), start_cost)


def package_cost(record, slow, start_cost):
    slow_set = set(slow)
    seconds = sum(value for node, value in record["tests"].items() if node not in slow_set)
    return seconds + start_seconds(record.get("container_count", 1), start_cost)


def lpt_schedule(records, slow_by_package, start_cost, slots):
    """Return (predicted wall clock, per-slot (load, package-cost) lists)."""
    bins = [(0.0, []) for _ in range(slots)]
    costs = {
        name: package_cost(record, slow_by_package.get(name, []), start_cost)
        for name, record in records.items()
    }
    for name in sorted(costs, key=lambda item: (-costs[item], item)):
        index = min(range(slots), key=lambda item: (bins[item][0], item))
        load, assigned = bins[index]
        bins[index] = (load + costs[name], assigned + [(name, costs[name])])
    return max((load for load, _assigned in bins), default=0.0), bins


def _groups(record, patterns):
    groups = {}
    for node, seconds in record["tests"].items():
        if is_always_fast(node, patterns):
            continue
        groups.setdefault(family_key(node), []).append((node, seconds))
    return {
        family: {
            "members": sorted(node for node, _seconds in members),
            "total": sum(seconds for _node, seconds in members),
            "slowest": max(seconds for _node, seconds in members),
        }
        for family, members in groups.items()
    }


def _refusal(records, slow, start_cost, slots, target):
    predicted, bins = lpt_schedule(records, slow, start_cost, slots)
    lines = [
        "cannot meet %.1f s target without demoting always-fast tests; minimum prediction is %.1f s"
        % (target, predicted)
    ]
    for index, (load, assigned) in enumerate(bins, 1):
        if load > target:
            packages = ", ".join("%s=%.1fs" % (name, cost) for name, cost in assigned)
            lines.append("slot %d over by %.1f s: %s" % (index, load - target, packages))
    raise PlanningError("\n".join(lines))


def build_plan(measurement, measurement_date, target=40.0, slots=4, always_fast_patterns=None):
    """Return deterministic tiers.json content, or raise PlanningError."""
    datetime.date.fromisoformat(measurement_date)
    if target <= 0 or slots not in (1, 2, 3, 4):
        raise PlanningError("target must be positive and slots must be between 1 and 4")
    records = measurement.get("packages", {})
    if not records:
        raise PlanningError("measurement contains no packages")
    failed = sorted(name for name, record in records.items() if record.get("status") != "ok")
    patterns = list(ALWAYS_FAST_PATTERNS if always_fast_patterns is None else always_fast_patterns)
    for name, record in sorted(records.items()):
        if not record.get("tests"):
            raise PlanningError("measurement has no test durations for %s" % name)

    all_nodes = {node for record in records.values() for node in record["tests"]}
    unmatched = [pattern for pattern in patterns if not any(matches_pattern(node, pattern) for node in all_nodes)]
    if unmatched:
        raise PlanningError("always-fast patterns match no measured tests:\n  " + "\n  ".join(unmatched))

    start_cost = float(measurement.get("container_start_seconds", 0.0))
    slow = {name: set() for name in records}
    groups = {name: _groups(record, patterns) for name, record in records.items()}
    remaining = {name: set(record["tests"]) for name, record in records.items()}
    files = {}
    for name, record in records.items():
        for node in record["tests"]:
            files.setdefault((name, file_key(node)), set()).add(node)

    protect_file_survivor = True
    while lpt_schedule(records, slow, start_cost, slots)[0] > target:
        candidates = []
        for name, package_groups in groups.items():
            for family, group in package_groups.items():
                members = set(group["members"]) - slow[name]
                if not members:
                    continue
                if sum(records[name]["tests"][node] for node in members) <= 0:
                    # Demoting a family measured at zero seconds cannot lower the prediction. This
                    # only saves iterations: the restore pass below would bring it back anyway.
                    continue
                if protect_file_survivor:
                    file_nodes = files[(name, file_key(family))]
                    if len(remaining[name] & file_nodes) <= len(members):
                        continue
                candidates.append((group["slowest"], group["total"], name, family, members))
        if not candidates:
            if protect_file_survivor:
                protect_file_survivor = False
                continue
            _refusal(records, slow, start_cost, slots, target)
        _slowest, _total, name, _family, members = max(candidates, key=lambda item: item[:4])
        slow[name].update(members)
        remaining[name].difference_update(members)

    # The loop demotes the slowest families wherever they are, including slots that never set the
    # prediction. Bring back every demoted family that still fits, cheapest first, so the fast tier
    # keeps as many tests as the target allows.
    demoted = sorted(
        (group["total"], name, family)
        for name, package_groups in groups.items()
        for family, group in package_groups.items()
        if set(group["members"]) <= slow[name]
    )
    for _total, name, family in demoted:
        members = set(groups[name][family]["members"])
        slow[name].difference_update(members)
        if lpt_schedule(records, slow, start_cost, slots)[0] > target:
            slow[name].update(members)

    predicted, bins = lpt_schedule(records, slow, start_cost, slots)
    packages = {}
    for name, record in sorted(records.items()):
        total = sum(record["tests"].values())
        slow_total = sum(value for node, value in record["tests"].items() if node in slow[name])
        packages[name] = {
            "measurement_status": record.get("status", "unknown"),
            "collected_count": len(record["tests"]),
            "container_count": record.get("container_count", 1),
            "measured_total_seconds": round(total, 6),
            "fast_total_seconds": round(total - slow_total, 6),
            "slow_total_seconds": round(slow_total, 6),
            "slow": sorted(slow[name]),
        }
    return {
        "schema_version": 1,
        "measurement_date": measurement_date,
        "target_seconds": target,
        "slots": slots,
        "container_start_seconds": round(start_cost, 6),
        "predicted_fast_seconds": round(predicted, 6),
        "measurement_failures": failed,
        "predicted_slots": [
            {"load_seconds": round(load, 6), "packages": [name for name, _cost in assigned]}
            for load, assigned in bins
        ],
        "always_fast_patterns": patterns,
        "packages": packages,
    }


def latest_measurement():
    paths = glob.glob(os.path.join(tempfile.gettempdir(), "wwaa-tier-measurement-*.json"))
    if not paths:
        raise PlanningError("no measurement file found; run make tier-measure or pass MEASUREMENT=<path>")
    return max(paths, key=os.path.getmtime)


def stale_problems(record, collected_ids):
    """Cheap stale-list checks against ids from pytest --collect-only -q."""
    collected = set(collected_ids)
    missing = sorted(set(record.get("slow", [])) - collected)
    problems = ["listed node id no longer exists: " + node for node in missing]
    difference = abs(len(collected) - int(record.get("collected_count", 0)))
    tolerance = len(record.get("slow", []))
    if difference > tolerance:
        problems.append(
            "collected test count changed by %d (recorded %d, now %d, tolerance %d)"
            % (difference, record.get("collected_count", 0), len(collected), tolerance)
        )
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("measurement", nargs="?", help="measurement JSON (default: latest in system temp)")
    parser.add_argument("--date", required=True, help="measurement date, YYYY-MM-DD")
    parser.add_argument("--target", type=float, default=40.0, help="predicted fast-tier budget in seconds")
    parser.add_argument("--slots", type=int, default=4, help="LPT scheduling slots")
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    try:
        path = args.measurement or latest_measurement()
        with open(path, encoding="utf-8") as handle:
            measurement = json.load(handle)
        plan = build_plan(measurement, args.date, args.target, args.slots)
        rendered = json.dumps(plan, indent=2, sort_keys=True) + "\n"
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered)
    except (OSError, ValueError, PlanningError) as exc:
        print("tier planning failed: %s" % exc, file=sys.stderr)
        return 1
    if plan["measurement_failures"]:
        print("measurement failures retained in the plan: " + ", ".join(plan["measurement_failures"]))
    slow_count = sum(len(record["slow"]) for record in plan["packages"].values())
    total_count = sum(record["collected_count"] for record in plan["packages"].values())
    print("wrote %s" % args.output)
    print("measurement %s: %d slow, %d fast; predicted %.1f s on %d slots" % (
        args.date, slow_count, total_count - slow_count, plan["predicted_fast_seconds"], args.slots))
    return 0


if __name__ == "__main__":
    sys.exit(main())

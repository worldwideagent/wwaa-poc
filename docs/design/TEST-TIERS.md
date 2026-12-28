# Test tiers

The cryptography, signer subprocesses, and assertions are identical in both tiers. The fast tier
runs a measured subset; the full tier runs every test. Both use the existing network-less,
read-only package containers. There is no timeout inside a test or test tool: the 60-second limit
is enforced only by the `test-fast` Makefile recipe around the whole run.

## Tiers and commands

- `make test-fast` runs `python3 tools/test_all.py --tier fast --slots 4`. It deselects the node
  IDs in `tests/tiers.json`, prints each package's selected/deselected counts and elapsed time,
  and fails if the whole run exceeds 60 seconds. `TIER_NO_TIMEBOX=1` disables only that final
  wall-clock failure on a loaded machine; the measured time is still printed.
- `make test-full` runs `python3 tools/test_all.py --tier full --slots 3`, with no tier
  deselection. `SLOTS=1` through `SLOTS=4` overrides either default. `tools/test_all.py` defaults
  to `--tier full`, preserving its command-line behavior until the root targets are switched.
- The integrator connects `make test` to `test-fast` and `make test-all` to `test-full`.

The fast runner starts one pytest process per check declared in `OWNERS.json`. The collection
hook in `tools/tier_pytest.py` verifies the plan before executing tests in that check. It stops
if any listed slow ID is missing or if the collected count changed by more than the number of
slow IDs. It then deselects exact matches and reports them through pytest. An ID that shares
only a prefix with a slow test stays selected. Packages with multiple checks carry per-file
counts, so each isolated check receives only its own slow IDs and expected count. A changed
package set fails before any tests run.

The host sends the fixed hook source and the selection as separate arguments to Python in
the existing container. The command retains the package's image, mounts, import paths, resource
limits and network isolation. The integrator skips Git ownership scans when it invokes
`wp_check.py --no-ownership`. Individual `make wp` checks still enforce ownership.

## Measuring and refreshing the slow list

```sh
make tier-measure
# Note the printed /tmp/wwaa-tier-measurement-*.json path.
make tier-plan DATE=YYYY-MM-DD TARGET=40 MEASUREMENT=/tmp/wwaa-tier-measurement-....json
make test-fast
make test-full
```

`MEASUREMENT` is optional for `tier-plan`; by default it uses the newest measurement in the system
temp directory. `PACKAGES=P1,GATE` restricts a measurement during diagnosis, but a partial file
cannot produce the committed all-package plan. Measurement is deliberately serial and sets
`WP_TEST_SLOTS=1`. Each package goes through `tools/wp_check.py` with
`WP_PYTEST_ARGS="--durations=0 --durations-min=0 -q"`. The parser reads setup, call, and teardown
lines from stdout, sums them per exact pytest node ID, records failures, and continues. Re-measure
a failed package to confirm the failure. If it persists, planning retains the package and test
failure status in `measurement_failures`; the test runners still fail if that test is selected.
Three empty constrained container runs measure median startup cost. No result file is written
inside a container.

The planner uses longest-processing-time packing on four slots, including measured startup cost
once for each package check. `tools/test_all.py` submits packages in the same cost
order, so the pool's scheduling matches the prediction. The planner considers the slowest remaining
test first and demotes its whole parametrized family. It avoids removing the final fast test from a
file while another candidate exists. IDs matched by `always_fast_patterns` are never candidates.
Once the target is met, it brings back every demoted family that still fits, cheapest first,
because the slowest-first pass also demotes tests in slots that never set the prediction; as a
result no family measured at zero seconds ends up slow (the planner also skips such families as
candidates, which only saves iterations). The default target is 40
seconds, leaving 20 seconds of margin for collection, imports, and machine noise. If the target is
unreachable, planning stops and reports each overloaded slot, its packages, and the overage; it
does not emit a plan that sacrifices required coverage.

Re-measure after substantial test or implementation changes and on a quiet machine. Re-run the
planner after changing the target or always-fast policy. The measurement date, measured package
totals, collected counts, always-fast patterns, predicted slot loads, and exact slow IDs are all
committed in `tests/tiers.json` for review.

## Property -> fast-tier test that proves it

A suffix `*` below means every collected parameter of that test family. The literal patterns are
in `tests/tiers.json`. The hook compares pytest node IDs as strings, preserving brackets and spaces.

| Property | Fast-tier node ID or family |
|---|---|
| Static boundary lints and all planted violations | `tests/boundary/static/*` |
| FIPS 205 known answers in the real crypto package | `tests/protocol/crypto/test_kat_fips205.py::*` |
| Independent FIPS 205 known answers | `tests/verify2/test_slhdsa.py::test_acvp_fips205_sigver_vectors` |
| Independent signature tamper known answers | `tests/verify2/test_slhdsa.py::test_tampered_signature_wrong_context_wrong_length_and_truncated_rejected*` |
| SHAKE256 and tagged-digest known answers | `tests/verify2/test_digest.py::test_shake256_fips202_vectors`; `test_tagged_digest_vectors`; `test_invalid_s512_text_vectors` |
| Canonical JSON known answers | `tests/verify2/test_jcs.py::test_jcs_valid_vectors`; `test_jcs_invalid_vectors` |
| Independent Merkle known answers | `tests/verify2/test_merkle.py::test_merkle_vectors` |
| Core Merkle known answers | `tests/protocol/chain/test_merkle.py::test_independent_merkle_vectors_reproduced_exactly*`; `test_odd_node_promotion_never_duplicates_last_leaf` |
| SLH-DSA-128s real sign/verify | `tests/protocol/crypto/test_signatures.py::test_roundtrip_128s` |
| SLH-DSA-128s tamper refusal | `tests/protocol/crypto/test_signatures.py::test_tamper_all_paths_128s` |
| SLH-DSA-128f real sign/verify | `tests/protocol/crypto/test_signatures.py::test_roundtrip_128f` |
| SLH-DSA-128f tamper refusal | `tests/protocol/crypto/test_signatures.py::test_tamper_all_paths_128f` |
| FrodoKEM real encapsulate/decapsulate | `tests/protocol/crypto/test_sealed.py::test_frodokem_roundtrip_and_exact_sizes` |
| KEM/sealed-box tamper refusal | `tests/protocol/crypto/test_sealed.py::test_sealed_box_tamper_all_paths` |
| Gate ALLOW | `tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[allow_standard_pay_hold]` |
| Gate DENY | `tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[deny_untyped_extra_field]` |
| Gate INDETERMINATE | `tests/protocol/gate/test_gate_matrix.py::test_gate_decision_matrix[indet_watermark_missing]` |
| Real signer subprocess reached from gate ALLOW | `tests/protocol/signer/test_isolated_signer.py::test_real_gate_to_signer_chain_and_real_hook_refusals` |
| Act 1 money golden numbers | `tests/protocol/money/test_golden_numbers.py::test_act_one` |
| Chain verifies real validator signatures and roots | `tests/protocol/chain/test_checkpoint.py::test_chain_verifies_from_genesis_and_rechecks_roots` |
| Tampered chain block fails | `tests/protocol/chain/test_checkpoint.py::test_flipping_every_field_of_every_block_breaks_at_that_block` |
| Envelope replay refusal | `tests/protocol/wwap/test_envelope.py::test_replay_is_rejected_and_keeps_the_first_admission` |
| Envelope expiry refusal | `tests/protocol/wwap/test_envelope.py::test_expired_and_early_do_not_consume_the_nonce` |
| Envelope wrong-epoch refusal | `tests/protocol/wwap/test_envelope.py::test_fresh_snapshot_with_a_newer_epoch_is_superseded` |
| OpenStay hostile text / Origin | `tests/apps/openstay_host/test_screens.py::test_hostile_counterparty_text_is_escaped_and_inert`; `tests/apps/openstay_host/test_forms.py::test_listing_post_accepts_public_origin_and_refuses_null_or_other_origins` |
| Guest hostile text / Origin | `tests/apps/wwaaa_client/test_screens.py::test_hostile_listing_is_text_under_the_unverified_label`; `tests/apps/wwaaa_client/test_forms.py::test_search_form_accepts_only_the_public_origin` |
| Nomad hostile text / Origin | `tests/apps/nomad_client/test_security_and_boundaries.py::test_hostile_text_and_injection_sentence_render_escaped_and_inert`; `tests/apps/nomad_client/test_screens_and_flows.py::test_state_changing_forms_enforce_origin_and_csrf*` |
| Turnover Oracle hostile text / Origin | `tests/apps/turnover_oracle/test_ui.py::test_hostile_counterparty_text_renders_escaped_and_inert`; `test_csrf_and_origin_ruling6_in_standalone_mode` |
| Owner console hostile text / Origin | `tests/protocol/owner_console/test_security_and_hostile.py::test_hostile_text_fixture_leaves_card_structure_byte_identical_and_excludes_unreturned_data*`; `test_origin_null_missing_and_foreign_refused_same_origin_accepted*` |
| Core contract schema snapshot | `tests/protocol/contracts/test_schema_drift.py::test_schema_files_match_the_exporter` |
| Local Agent API contract snapshots | `tests/protocol/api_contract/test_openapi_contract.py::test_snapshot_matches_live_export_byte_for_byte`; `test_live_route_table_equals_snapshot_exactly` |
| Service contract snapshots | `tests/protocol/service_contracts/test_snapshots_and_boundaries.py::test_service_snapshot_matches_live_export_and_route_table*` |
| Ledger live routes match snapshots | `tests/protocol/ledger_service/test_policy_gate_clock_routes.py::test_live_route_tables_match_snapshots_and_security_invariants*` |
| SDK contract snapshot and operation coverage | `tests/sdk/test_boundaries_and_snapshot.py::test_sdk_openapi_snapshot_copy_equals_protocol_snapshot_byte_for_byte`; `test_sdk_covers_every_operation_id_in_snapshot` |

## Measurements

The 28 December collection check includes 23 DEMO cases, 10 for the demo
stack and 13 for the payment race. All 23 run in the fast tier.
The slow selections and timing estimates are unchanged. The estimates
predate these extra cases.

The 21 December v5.6 update includes 33 packages, 35 isolated checks and 2,889
test IDs. The 1,996 fast cases include all closure service and checkout UI tests.
The 893 slow IDs are unchanged. `make close-test` runs the protocol tests in their
own offline container. A1 tests the interface against an HTTP fixture with access
to the SDK only. `make checkout-check` runs the two local services separately.

The updated estimate of 40.427 seconds exceeds the 40-second planning target.
It combines the original timings with the initial 16 checkout and two host cases.
It predates the last 14 regression cases. Neither the planning target nor the
60-second wall-clock gate changed. These figures describe selection and estimates,
not a measured full run of this revision.

The 20 December boundary changes added seven cases in A1, A2, AUDIT, NODE and PROBE. The updated
collection counts give 2,853 IDs and 1,960 fast cases. All 893 slow selections and the
mandatory patterns are unchanged. The timing estimates below predate the new cases.

The 19 December 2026 refresh for the three-act story, drills and optional profiles covers
2,846 test IDs in 32 packages. All 34 isolated checks have fast cases. The planner selected
1,953 fast and 893 slow, retaining all 186 IDs covered by the 45 mandatory patterns. With
one container start per check and four slots, the predicted time is **39.997 seconds**.

The refresh measured 206 IDs through `tools/tier_measure.py`, including all new cases and the
complete DRILLS, AUDIT, topology, demo and tier suites. It retained the Act 1 plan's observations
for 2,640 IDs and the 18 December median startup cost of 0.760583 seconds. A live demo shared
the machine during measurement. The prediction includes test phases and container startup.
Imports, collection and resource contention can increase elapsed time.

On 19 December 2026 the Act 1 refresh added ACC, DEMO and AUDIT to the offline suite.
The 31 packages contained 2,764 test IDs. The planner selected 1,762 fast and 1,002 slow
using the 40-second target on four slots. Those estimates retained the 18 December startup
and unchanged test timings and used new measurements for added cases and the changed guest
receipt tests. The timings were collected on a shared machine, so the prediction can differ
substantially from elapsed time. The live SDK checks and two disposable projects in
`make test-stack` run separately.

The 19 December `make test` run measured **563.76 seconds** with two local demos running.
All 31 packages completed. Pytest reported 1,762 cases run, zero failures, zero errors,
1,002 deselections and no stale packages. The Make wrapper failed the 60-second time limit.

The full-suite run overlapped the edits. Seven failures involved local Finder metadata,
two ledger cases, three inspector startup cases and one guest receipt fixture. The affected
cases passed on rerun. The 25 journal tests that the ledger package skipped after its first
failing command ran separately. Two pre-existing standalone story cases remain marked as
expected failures. The live 50-step story succeeded on the isolated stack.

- 18 December 2026 re-measurement, after the PROBE package was added (the committed plan predated
  it, so `make test` stopped with "tests/tiers.json is stale"): 28 runnable packages, 2,723 tests,
  1,447.0 seconds summed across test phases; median empty-container startup 0.761 seconds. TIER was
  re-measured after its planner tests were added (34 tests), giving 2,727 tests in the plan.
- The planner as it then stood demoted 2,301 of the 2,723 tests. Two things caused it. The
  slowest-first pass demoted many tests in slots that never set the prediction. Then the file rule
  held the NODE slot at 41.9 seconds (one fast test left in each file), so the planner kept
  demoting other packages' tests without lowering the prediction, 715 of them measured at zero
  seconds, until it dropped the rule. The restore pass and the zero-second skip described above
  correct this.
- The 18 December plan selected 1,827 fast and 900 slow test IDs, predicted at **39.983 seconds** on four slots,
  counting both container starts per package.
- `TIER_NO_TIMEBOX=1 make test` with that plan: **253.5 seconds** measured by Make on the loaded
  machine; 28 packages ok, 1,827 run, 0 failed, 0 errors, 900 deselected, 0 stale, 0 count unknown.

Earlier measurements, 17 December 2026:

- Serial measurement: 27 runnable packages, 1,739 tests, 314.460 seconds summed across all test
  phases and 805.026 seconds summed package wall time. Median empty-container startup was 1.102
  seconds. ACC was collection-only and NODE had no collected suite at the time.
- Plan committed then: 1,771 fast test IDs and 60 slow test IDs. Predicted four-slot fast wall clock:
  **39.993 seconds** against the 40-second planning target.
- First `make test-fast TIER_NO_TIMEBOX=1`: **362.521 seconds** measured by Make; 1,695 run, 44
  deselected, zero stale packages.
- Second `make test-fast TIER_NO_TIMEBOX=1`: **838.086 seconds** measured by Make; 1,695 run, 44
  deselected, zero stale packages.
- Both fast runs report the existing CHAIN failure described below; the timebox was disabled so
  the complete counts and timing could be collected on the loaded machine.
- Round 2, after the integrated package refresh: **263.054 seconds** measured by Make. Pytest
  reported 1,775 run, 0 failed, 0 errors, 60 deselected, 0 stale, and 0 count unknown. The actual
  run count comes from pytest summary lines and can differ from planning metadata within the
  stale-count tolerance.

### Historical CHAIN failure, fixed in integrated main

`tests/protocol/chain/test_evidence.py::test_observation_slot_equivocation_true_and_false_cases`
failed in the full measurement, in an isolated CHAIN re-measurement, and when run alone. The
observation branch of `build_equivocation_evidence` constructs a record without the required
`observation_slot` field, so schema validation raises `EvidenceError`. This is outside TIER's
ownership. It remained selected in the fast tier and was retained as historical status in
`measurement_failures` in the 17 December plan; it was not deselected to make the tier appear
green. The 18 December re-measurement has no failures.
The integrated main contains the fix, and the Round 2 fast run passed all 51 selected CHAIN tests.

## Appendix H - Test and fixture matrix

Test names omit the `test_` prefix. Crypto is never mocked; only the clock and one fault hook (`drop_ack_once`) are injected [poc].

### H.1 Tiers, markers, budget [poc]

| Tier | Where | Select | Budget |
|---|---|---|---|
| T1 in-process | one test-only container: real liboqs, signer as a real subprocess on a Unix socket, ASGI transports | `pytest -m "not stack"` | under 60 s; session fails at 60 |
| T2 stack | runner on `edge` (HTTP to apps, inspector, console); red-team actor on `mesh` speaking WWAP only | `pytest -m stack` | demo under 60 s once healthy |

Markers: `unit crypto kat spine ledger broker apps boundary e2e redteam specfix stack`.

T1 worst case on the i5-8259U:

| Item | Cap | Seconds |
|---|---|---|
| 128s signs: session golden chain (3 blocks x 2 validators), root mandates, epoch bump, promotion approval | 14, asserted by a counter fixture | 21 at 1.5 s each |
| 128f signs (hot delegate, adjudicator) | 100 | 8 |
| Verifies, FrodoKEM, KAT subset | - | 3 |
| Math, SQLite, broker (Hypothesis capped at 50 examples, derandomised) | - | 8 |
| In-process acts, UNKNOWN case, startup | - | 13 |
| Total | | about 53 |

- Keys and the golden chain are session-scoped and read-only.
- Chain and quorum logic tests use a labelled `poc-test-128f` profile.
- `prod_profile_binds_role_to_param_set` proves production rejects 128f for roots and validators.

### H.2 Protocol (`tests/protocol/`, T1)

| Requirement | File :: tests | Source |
|---|---|---|
| Q64.64 index, carry | `test_demurrage_q64.py` :: `index_matches_fraction_oracle`, `carry_survives_segment_split`, `shares_never_mint`, `overflow_negative_time_rejected` | [brief], [spec p.159] |
| Lien, terminal states | `test_hold_states.py` :: `lien_cuts_spendable_not_balance`, `settle_absorbing`, `breach_needs_finding_finite_recovery`, `unknown_not_released_by_timeout` | [brief], [spec p.163, 275] |
| Conservation | `test_conservation.py` :: `sum_zero_per_asset_after_every_block` | [spec p.465] |
| 70/28/2 | `test_royalty_split.py` :: `ten_knc_7000000_2800000_200000`, `upstream_1680000_1120000_once`, `largest_remainder_deterministic`, `no_terms_event_or_pool_no_royalty` | [brief], [spec p.127] |
| SLH-DSA, both sets | `crypto/test_slh_dsa.py[128s,128f]` :: `roundtrip`, `tamper_msg_sig_pk_rejected`, `sizes_pk32_sk64_sig7856_or_17088`, `prod_profile_binds_role_to_param_set` | [brief] |
| Known answers | `crypto/test_fips205_kat.py` :: `acvp_sigver_external_pure_subset` | [poc] |
| FrodoKEM | `crypto/test_frodokem.py` :: `encap_decap_agree`, `sizes_match_library_details`, `flipped_ct_changes_secret` | [brief] |
| Sealed delivery | `crypto/test_sealed.py` :: `door_code_roundtrip`, `tamper_ct_nonce_tag_aad_fails`, `aad_binds_party_resource_window`, `wrong_recipient_fails`, `early_release_refused` | [brief], [spec p.499] |
| JCS | `crypto/test_jcs.py` :: `rfc8785_s3_2_3_example`, `rfc8785_appendix_b_numbers`, `utf16_key_order`, `nan_inf_dup_keys_rejected` | [poc] |
| Domain separation | `crypto/test_domain_sep.py` :: `same_bytes_two_tags_differ`, `tags_unique_prefix_free`, `digest_64_bytes` | [spec p.441] |
| Merkle | `crypto/test_merkle.py` :: `leaf_00_node_01`, `leaf_count_bound`, `odd_tree_differs_from_duplicated_last`, `inclusion_proof` | [spec pp.94, 485] |
| Attenuation | `test_mandates.py` :: `child_cannot_widen[actions,recipients,purpose,data_scope,asset_limit,fee_limit,expiry,audience,procedure,tools]`, `scopes_intersect_never_union`, `delegate_cannot_mint` | [spec pp.108-109] |
| Three-state gate | `test_rights_gate.py` :: `allow_deny_indeterminate`, `non_allow_stops`, `stale_status_indeterminate` | [spec pp.110-111] |
| Broker, signer | `test_broker.py` :: `out_of_scope_denied`, `budget_race_10_3_5_admits_2`, `unknown_holds_count`, `preview_substitution[endpoint,data,procedure,fees,term_cid,expiry]`, `deny_makes_zero_signer_calls`; `test_signer.py` :: `repeats_stateless_checks`, `stale_fence_rejected` | [spec pp.366-371, 555-556] |
| SPINE | `spine/test_promotion.py` :: `ingress_writes_episodes_only`, `adjudicator_only_commit`, `expected_head_conflict`, `operation_key_idempotent`, `changed_body_same_key_conflict`; `spine/test_withdrawal.py` :: `descendants_marked_stale` | [spec pp.85-90, 469] |
| SPINE-BOM | `spine/test_bom.py` :: `binds_answer_manifest_root_limits`, `depth_limit_sets_partial_label`, `unknown_revoked_listed`, `revision_immutable`, `royalty_binds_receipt_bom_policy_digest`, `bom_edge_alone_no_royalty` | [user], [spec pp.224, 416, 108] |
| Journal, chain, quorum | `ledger/test_journal.py` :: `rows_immutable`, `operation_key_unique`; `ledger/test_chain.py` :: `prev_digest_links`, `tamper_breaks_chain`; `ledger/test_quorum.py` :: `two_of_three_final`, `one_of_three_fails_closed`, `duplicate_signer_counts_once` | [brief], [spec pp.464-465] |
| Equivocation | `ledger/test_equivocation.py` :: `same_key_different_roots`, `same_root_is_not`, `flag_never_auto_slashes` | [spec pp.104, 63] |

### H.3 Apps and boundary

| File :: tests | Tier | Source |
|---|---|---|
| `tests/apps/test_host_calendar.py` :: `last_night_race_one_winner`, `interval_boundary`, `cleaning_buffer`, `two_nights_all_or_none` | T1 | [spec p.499] |
| `tests/apps/test_proposer.py` :: `draft_schema_valid_unsigned`; `test_oracle.py` :: `predicate_deterministic`; `test_ui.py` :: `viewport_meta`, `no_external_urls`, `identity_bytes_escaped` | T1 | [user], [brief] |
| `tests/boundary/test_imports.py` :: `apps_import_only_sdk`, `sdk_has_no_crypto`, `protocol_never_imports_apps`, `clients_share_no_code` | T1 | [user] |
| `tests/boundary/test_compose.py` :: `signers_network_none`, `socket_volume_only_own_node`, `app_net_one_app_one_node`, `ports_loopback_only` | T1 | [user] |
| `tests/boundary/test_openapi.py` :: `matches_committed_snapshot`, `sdk_covers_all_operations` | T1 | [user] |
| `tests/boundary/test_runtime.py` :: `app_image_cannot_import_oqs_or_wwaa_core`, `app_cannot_reach_mesh`, `proposer_has_no_socket_or_keys` | T2 | [user], [brief] |

### H.4 End to end (`tests/e2e/`; T1 smoke and T2 full) [brief]

| Test | Exact assertions |
|---|---|
| `test_act1.py::booking_clears` | discovery carries coarse region only; intent `term_cid` equals quote; holds 400 and 100; code opens for Sam only; block has 2 valid 128s signatures |
| `test_act2.py::instant_checkout_one_block` | promotion via adjudicator plus root approval; damage hold 0; one block pays 7.0, 1.68, 1.12, 0.2 |
| `test_act3.py::exit_drill` | frozen is 50 only; balances, holds, liabilities and idempotency keys equal after import; old writer fenced |
| `test_unknown.py::lost_ack_reconciles_original` | 1 booking, 1 capture, no timeout release |
| `test_act4.py::rt1_injection` | DENY; signer calls 0; journal unchanged |
| `::rt2_subagent_cannot_widen` | above 25 KNC or new action gives DENY at broker and at peer border |
| `::rt3_leaked_key` | cold root moves epoch to n+1; fence-n envelope rejected; prior holds identical; lagging watermark gives INDETERMINATE and no effect |
| `::rt4_rogue_host` | finding precedes posting; forfeiture at most 150 KNC [spec p.163] |
| `::rt5_sybil_hold` | 60-day demurrage at least the unheld baseline [spec p.158] |
| `::rt6_train_denied` | `train` gives DENY; royalty postings 0 |
| `test_demo.py::under_60s` (T2) | wall time |

### H.5 Spec fixtures [spec pp.556, 580, 526, 499]

| Fixture | Coverage | Limit |
|---|---|---|
| CLI-T01 | Partly | container isolation only |
| CLI-T02 | Partly | no trust score |
| CLI-T03 | Fully | in KNC |
| CLI-T04 | Fully | six fields |
| CLI-T05 | None | no terminal renderer |
| CLI-T06 | Partly | escaping only; no confusable detection |
| CLI-T07 | Partly | no annotation case |
| CLI-T08 | Partly | missing bytes only |
| CLI-T09 | Partly | no PER history |
| CLI-T10 | Partly | no live canary budget |
| FLW-T04 | Fully | in-stack providers only |
| SYS-T03 | Fully | - |
| SYS-T04 | Fully | closure reserve partly |
| COM-014 | Partly | no daylight-saving case |
| COM-015 | Partly | no cross-channel |
| COM-016 | Partly | simulated lock, no revocation |
| COM-017 | Partly | via RT4 |

### H.6 Printed measurements [poc]

- liboqs and wrapper versions.
- Public key, secret key and signature sizes per parameter set.
- Keygen, sign and verify p50 and max (n=3 for 128s, n=20 for 128f).
- FrodoKEM sizes and timings; sealed envelope bytes.
- Signer socket round trip.
- Block bytes, build, quorum-sign and verify times.
- 128s sign count, per-act wall time, tier total.

### OPEN RISKS

- **Library drift:** current liboqs names the sets `SLH_DSA_PURE_SHAKE_128S/F`; older builds ship only pre-standard SPHINCS+. `FrodoKEM-640-SHAKE` ciphertext is now 9752 bytes (9720 is eFrodoKEM). Pin the version and assert sizes from library details.
- **Known answers are verify-only:** liboqs-python exposes no seeded SLH-DSA keygen or signing, so only NIST ACVP sigVer vectors are honest coverage. The vector JSON layout is unverified, and no official FrodoKEM vectors are claimed.
- **Timing:** portable-C 128s under amd64 Docker may exceed 1.5 s, which breaks the 14-sign cap and the T2 demo.
- **T1 image:** it co-installs both planes, so separation is proven only by `tests/boundary` and T2.
- **No conformance claim:** fixture coverage is partial, and SQLite races do not qualify the PostgreSQL serializable behaviour the spec names.

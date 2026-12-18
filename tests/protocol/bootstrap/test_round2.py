"""Round 2 tests for package BOOT (Rulings 13, 14, 16; Amendments 3-5; Findings 6 & 25).

Every test uses real liboqs cryptography (SLH-DSA-128s, SLH-DSA-128f,
FrodoKEM-640-SHAKE) and real daemon subprocesses under ``/tmp`` — zero mocked
cryptography and zero wall-clock assertions.
"""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import LABEL_PATTERN
from wwaa_core.canonical import dumps, format_hex, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import make_key_record
from wwaa_core.spine.store import Store
from wwaa_core.types import record_digest, validate
from wwaa_core.types.model import ASSET_PATTERN, ID_PATTERN
from wwaa_core.types.signing import SignerResult, SignPurpose
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    GenesisError,
    _pending_contract,
    build_genesis,
    load,
    validate_genesis,
)
from wwaa_services.bootstrap import genesis as genesis_mod
from wwaa_services.bootstrap.pub_reader import (
    COLD_ACCEPTANCES_FILENAME,
    read_public_directories,
    write_actor_public_records,
)
from wwaa_services.bootstrap.seed import load_peers, load_seed
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.isolated_signer.client import IsolatedSignerClient

from tests.protocol.bootstrap.conftest import (
    ACTS_PATH,
    CAST_PATH,
    PEERS_PATH,
    REPO_ROOT,
    SEED_PATH,
    SIGNER_NAMES,
    VALIDATOR_IDS,
    HolderCluster,
    _stop_proc,
    _wait_for_ready,
)

STRINGS_PATH = REPO_ROOT / "scenarios" / "fixtures" / "strings.json"


def _clean_bootstrap_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "WWAA_PUB_DIRS",
        "WWAA_PUB_ROOT",
        "WWAA_SEED_FILE",
        "WWAA_PEERS_FILE",
        "WWAA_PEERS",
        "WWAA_GENESIS_DIR",
        "WWAA_GENESIS_FILE",
        "WWAA_DEMO_HOOKS",
        "WWAA_SIGNING_PROFILE",
        "WWAA_COLD_HOLDER_ID",
        "WWAA_ALLOW_UNSIGNED_ACCEPTANCES",
    ):
        env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def _run_bootstrap_cli(
    args: list[str], *, env_overrides: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "wwaa_services.bootstrap", *args],
        capture_output=True,
        text=True,
        env=_clean_bootstrap_env(env_overrides),
        check=False,
    )


@pytest.mark.crypto
@pytest.mark.slow
def test_end_to_end_signer_lazy_cold_root_pin_from_genesis_and_refusal(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    """Real end-to-end sequence: signers start with only --genesis-path before genesis exists,
    publish keys, bootstrap writes genesis, each owner signer pins its cold root on first
    request that needs it, and a signer not listed on the account refuses."""
    uid_str = str(os.geteuid())
    genesis_dir = tmp_path / "genesis"
    genesis_path = genesis_dir / "genesis.json"
    assert not genesis_path.exists()

    procs: list[subprocess.Popen[bytes]] = []
    ready_pairs: list[tuple[Path, subprocess.Popen[bytes]]] = []
    signers: dict[str, tuple[Path, Path, Path, IsolatedSignerClient]] = {}

    signer_accounts: dict[str, str | None] = {
        "sam-signer": "sam",
        "alex-signer": "alex",
        "maya-signer": "maya",
        "nomad-signer": None,
    }

    try:
        # 1. Start 4 fresh stack signers + 1 rogue signer with ONLY --genesis-path (file absent).
        for holder_id, acct_id in signer_accounts.items():
            kdir = tmp_path / "keys" / holder_id
            sdir = tmp_path / "socks" / holder_id
            pdir = tmp_path / "pub" / holder_id
            rfile = tmp_path / "ready" / f"{holder_id}.ready"
            for d in (kdir, sdir, pdir):
                d.mkdir(parents=True, exist_ok=True)
            cmd = [
                sys.executable,
                "-m",
                "wwaa_services.isolated_signer",
                "--socket-dir",
                str(sdir),
                "--keys-dir",
                str(kdir),
                "--pub-dir",
                str(pdir),
                "--allowed-uids",
                uid_str,
                "--genesis-path",
                str(genesis_path),
                "--ready-file",
                str(rfile),
            ]
            if acct_id is not None:
                cmd.extend(["--account-id", acct_id])
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(proc)
            ready_pairs.append((rfile, proc))
            signers[holder_id] = (kdir, sdir, pdir, IsolatedSignerClient(sdir))

        # Rogue signer claiming account "sam" whose delegate key will NOT be in genesis.json.
        rogue_kdir = tmp_path / "keys" / "rogue-signer"
        rogue_sdir = tmp_path / "socks" / "rogue-signer"
        rogue_pdir = tmp_path / "pub_rogue" / "rogue-signer"
        rogue_rfile = tmp_path / "ready" / "rogue-signer.ready"
        for d in (rogue_kdir, rogue_sdir, rogue_pdir):
            d.mkdir(parents=True, exist_ok=True)
        rogue_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "wwaa_services.isolated_signer",
                "--socket-dir",
                str(rogue_sdir),
                "--keys-dir",
                str(rogue_kdir),
                "--pub-dir",
                str(rogue_pdir),
                "--allowed-uids",
                uid_str,
                "--account-id",
                "sam",
                "--genesis-path",
                str(genesis_path),
                "--ready-file",
                str(rogue_rfile),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(rogue_proc)
        ready_pairs.append((rogue_rfile, rogue_proc))
        rogue_client = IsolatedSignerClient(rogue_sdir)

        cold_client = holder_cluster.cold.client
        cold_pdir = holder_cluster.cold.pub_dir
        val_pub_dirs = list(holder_cluster.validators_128f.pub_dirs.values())

        for rfile, proc in ready_pairs:
            _wait_for_ready(rfile, proc)

        # 2. Before genesis exists, a pin-requiring PROCEDURES PROMOTE request MUST refuse.
        def _build_promote_request(
            owner: str,
            node_id: str,
            exec_domain: str,
            kset_commit: str,
        ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
            target_rev = "s512:" + ("42" * 64)
            approval = validate(
                "spine.owner_approval",
                {
                    "schema": "wwaa-poc/spine.owner_approval/1",
                    "kind": "PROMOTION_APPROVAL",
                    "subject_digest": target_rev,
                    "account_id": owner,
                    "node_id": node_id,
                    "expires_at": "200",
                },
            )
            approval_digest = digest_text(record_digest("spine.owner_approval", approval))
            approval_ctx = validate(
                "signed.context",
                {
                    "schema": "wwaa-poc/signed.context/1",
                    "protocol_id": "wwaa-poc",
                    "profile_version": "1",
                    "suite_id": SUITE_SLH_DSA_128S,
                    "execution_domain_digest": exec_domain,
                    "account_id": owner,
                    "policy_epoch": "1",
                    "authority_id": owner,
                    "purpose": SignPurpose.APPROVAL.value,
                    "audience": node_id,
                    "operation_id": f"op-approve-{owner}",
                    "nonce": secrets.token_hex(16),
                    "validity_and_fence": {
                        "not_before": "0",
                        "expires_at": "200",
                        "writer_fence": None,
                    },
                    "keyset_commitment": kset_commit,
                    "payload_digest": approval_digest,
                },
            )
            approval_code = f"pin-test-{owner}-{secrets.token_hex(6)}"
            cold_res = cold_client.sign_approval(
                account_id=owner,
                m=approval_ctx,
                payload=approval,
                approval_code=approval_code,
                approval_binding=build_approval_binding(
                    approval_code=approval_code,
                    account_id=owner,
                    node_id=node_id,
                    kind="PROMOTION_APPROVAL",
                    payload_digest=approval_digest,
                ),
            )
            assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
            approval_sig = validate(
                "signature.block",
                {
                    "schema": "wwaa-poc/signature.block/1",
                    "alg": SUITE_SLH_DSA_128S,
                    "key_id": cold_res.key_id,
                    "sig": format_hex(cold_res.signature),
                    "ctx": approval_ctx,
                },
            )
            decision = validate(
                "spine.promotion_decision",
                {
                    "schema": "wwaa-poc/spine.promotion_decision/1",
                    "decision_id": f"dec-{owner}-1",
                    "target_revision_digest": target_rev,
                    "expected_head_digest": None,
                    "spine_class": "PROCEDURES",
                    "outcome": "PROMOTE",
                    "owner_approval_digest": approval_digest,
                    "bom_digest": None,
                },
            )
            dec_digest = digest_text(record_digest("spine.promotion_decision", decision))
            dec_ctx = validate(
                "signed.context",
                {
                    "schema": "wwaa-poc/signed.context/1",
                    "protocol_id": "wwaa-poc",
                    "profile_version": "1",
                    "suite_id": SUITE_SLH_DSA_128F,
                    "execution_domain_digest": exec_domain,
                    "account_id": owner,
                    "policy_epoch": "1",
                    "authority_id": owner,
                    "purpose": SignPurpose.SPINE_DECISION.value,
                    "audience": node_id,
                    "operation_id": f"op-dec-{owner}",
                    "nonce": secrets.token_hex(16),
                    "validity_and_fence": {
                        "not_before": "0",
                        "expires_at": "200",
                        "writer_fence": None,
                    },
                    "keyset_commitment": kset_commit,
                    "payload_digest": dec_digest,
                },
            )
            evidence = {
                "mandate_chain": [],
                "approval_digest": approval_digest,
                "policy_head_digest": None,
            }
            return dec_ctx, decision, evidence, approval, approval_sig

        # Pre-genesis refusal check on sam-signer (genesis.json does not exist yet).
        dummy_digest = "s512:" + ("11" * 64)
        pre_ctx, pre_dec, pre_ev, pre_app, pre_sig = _build_promote_request(
            "sam", "sam-node", dummy_digest, dummy_digest
        )
        pre_res = signers["sam-signer"][3].sign_spine_decision(
            account_id="sam",
            m=pre_ctx,
            payload=pre_dec,
            evidence=pre_ev,
            owner_approval=pre_app,
            owner_approval_signature=pre_sig,
        )
        assert pre_res.result is SignerResult.REFUSED
        assert pre_res.code is ReasonCode.VERIFICATION_UNAVAILABLE
        sam_state_before = loads_strict((signers["sam-signer"][0] / "state.json").read_bytes())
        assert sam_state_before["pinned_cold_root"] is None

        # 3. Run real bootstrap subprocess to write genesis.json.
        pub_dirs = [signers[h][2] for h in SIGNER_NAMES] + [cold_pdir] + val_pub_dirs
        boot_proc = _run_bootstrap_cli(
            [
                "--pub-dirs",
                ",".join(str(p) for p in pub_dirs),
                "--seed",
                str(SEED_PATH),
                "--peers-file",
                str(PEERS_PATH),
                "--genesis-dir",
                str(genesis_dir),
                "--signing-profile",
                "test-128f",
            ]
        )
        assert boot_proc.returncode == 0, f"stdout={boot_proc.stdout}\nstderr={boot_proc.stderr}"
        assert genesis_path.is_file()
        loaded_genesis = load(genesis_path)

        # 4. Each owner signer lazily pins its cold root from genesis.json on first request.
        def _prepare_owner_req(owner_id: str) -> tuple[str, Any]:
            acct = loaded_genesis.account(owner_id)
            assert acct.node_id is not None and acct.keyset_commitment is not None
            return owner_id, _build_promote_request(
                owner_id,
                acct.node_id,
                loaded_genesis.ledger.execution_domain_digest,
                acct.keyset_commitment,
            )

        with ThreadPoolExecutor(max_workers=3) as pool:
            owner_reqs = dict(pool.map(_prepare_owner_req, ("sam", "alex", "maya")))

        for owner_id, signer_name in (
            ("sam", "sam-signer"),
            ("alex", "alex-signer"),
            ("maya", "maya-signer"),
        ):
            dec_ctx, decision, evidence, approval, approval_sig = owner_reqs[owner_id]
            kdir, _sdir, _pdir, client = signers[signer_name]
            res = client.sign_spine_decision(
                account_id=owner_id,
                m=dec_ctx,
                payload=decision,
                evidence=evidence,
                owner_approval=approval,
                owner_approval_signature=approval_sig,
            )
            assert res.result is SignerResult.SIGNED, f"{signer_name} refused: {res}"
            state_after = loads_strict((kdir / "state.json").read_bytes())
            acct = loaded_genesis.account(owner_id)
            assert acct.cold_root_key is not None
            assert state_after["pinned_cold_root_key_id"] == acct.cold_root_key.key_id
            assert state_after["pinned_cold_root"] == acct.cold_root_key.key_record

        # 5. Signer shown a genesis file that does NOT list its own delegate key for its account REFUSES.
        sam_ctx, sam_dec, sam_ev, sam_app, sam_sig = owner_reqs["sam"]
        rogue_res = rogue_client.sign_spine_decision(
            account_id="sam",
            m=sam_ctx,
            payload=sam_dec,
            evidence=sam_ev,
            owner_approval=sam_app,
            owner_approval_signature=sam_sig,
        )
        assert rogue_res.result is SignerResult.REFUSED
        assert rogue_res.code is ReasonCode.VERIFICATION_UNAVAILABLE
        rogue_state = loads_strict((rogue_kdir / "state.json").read_bytes())
        assert rogue_state["pinned_cold_root"] is None

        # Standby nomad-signer is also NOT bound to any account in genesis and must refuse too.
        nomad_res = signers["nomad-signer"][3].sign_spine_decision(
            account_id="sam",
            m=sam_ctx,
            payload=sam_dec,
            evidence=sam_ev,
            owner_approval=sam_app,
            owner_approval_signature=sam_sig,
        )
        assert nomad_res.result is SignerResult.REFUSED
        assert nomad_res.code is ReasonCode.VERIFICATION_UNAVAILABLE
        nomad_state = loads_strict((signers["nomad-signer"][0] / "state.json").read_bytes())
        assert nomad_state["pinned_cold_root"] is None
    finally:
        for proc in procs:
            _stop_proc(proc)


@pytest.mark.unit
def test_identifiers_match_frozen_grammars_and_k_old_everywhere() -> None:
    """Every seeded identifier matches frozen grammars and cast.json; red-team delegate is k-old."""
    id_re = re.compile(ID_PATTERN)
    asset_re = re.compile(ASSET_PATTERN)
    label_re = re.compile(LABEL_PATTERN)

    seed = load_seed(SEED_PATH)
    peers = load_peers(PEERS_PATH)
    cast = {entry["id"]: entry for entry in json.loads(CAST_PATH.read_text(encoding="utf-8"))["cast"]}

    # Red-team second delegate key is k-old (matching cast.json), never k_old.
    assert "k-old" in cast
    assert len(seed.extra_delegates) == 1
    assert seed.extra_delegates[0].key_name == "k-old"
    assert "k_old" not in SEED_PATH.read_text(encoding="utf-8")

    # Ledger identifiers
    assert asset_re.fullmatch(seed.ledger.asset_id)
    for ident_val in (
        seed.protocol_id,
        seed.ledger.log_namespace,
        seed.ledger.branch_id,
        seed.ledger.issuer,
        *seed.validators.ids,
    ):
        assert id_re.fullmatch(ident_val), f"invalid identifier: {ident_val!r}"

    # Runtimes, accounts, bonds, acceptances, extra delegates, seeded procedures
    for rt in seed.runtimes:
        assert id_re.fullmatch(rt.runtime_id)
        assert id_re.fullmatch(rt.node_id)
        assert id_re.fullmatch(rt.signer_id)
    for acct in seed.accounts:
        assert id_re.fullmatch(acct.account_id)
        if acct.role in {"owner", "payee"}:
            assert acct.account_id in cast
    for bond in seed.bonds:
        assert id_re.fullmatch(bond.bond_id)
        assert id_re.fullmatch(bond.account_id)
    for acc in seed.royalty_acceptances:
        assert id_re.fullmatch(acc.acceptance_id)
        assert id_re.fullmatch(acc.policy_id)
        assert id_re.fullmatch(acc.publisher_account_id)
        assert id_re.fullmatch(acc.pool_account_id)
        for acct_id in acc.accepting_accounts:
            assert id_re.fullmatch(acct_id)
    for extra in seed.extra_delegates:
        assert id_re.fullmatch(extra.holder_id)
        assert id_re.fullmatch(extra.key_name)
        assert id_re.fullmatch(extra.owner_account_id)
    for proc in seed.seeded_procedures:
        assert id_re.fullmatch(proc.procedure_id)
        assert id_re.fullmatch(proc.publisher_account_id)
        assert id_re.fullmatch(proc.bom_id)
        assert label_re.fullmatch(proc.purpose)

    # Peers identifiers
    assert id_re.fullmatch(peers.sequencer.node_id)
    for nid in peers.nodes:
        assert id_re.fullmatch(nid)
    for vid in peers.validators:
        assert id_re.fullmatch(vid)


@pytest.mark.crypto
def test_delegate_label_map_and_ledger_issuer_accessors_and_collision_errors(
    holder_cluster: HolderCluster,
    bootstrapped_genesis_128f: Path,
    tmp_path: Path,
) -> None:
    """Genesis exposes typed delegate-label -> key_id and ledger_issuer accessors and rejects
    label collisions or keys enrolled under two accounts."""
    peers_cfg = load_peers(PEERS_PATH)
    raw_seed = loads_strict(SEED_PATH.read_bytes(), reject_noncanonical=False)
    pub_dirs = holder_cluster.pub_dirs_128f(include_redteam=True)
    bundle = read_public_directories(
        pub_dirs,
        expected_signers=SIGNER_NAMES,
        expected_validators=VALIDATOR_IDS,
        optional_actors=("redteam-actor",),
        signing_profile=SigningProfile.TEST_128F,
    )
    genesis = load(bootstrapped_genesis_128f)
    k_old_rec = make_key_record(SUITE_SLH_DSA_128F, holder_cluster.redteam_keypair.public_key)
    k_old_kid = digest_text(record_digest("key", k_old_rec))

    # Typed accessors for ledger issuer and delegate label -> key_id
    assert genesis.ledger_issuer() == "ledger-sequencer"
    sam_labels = genesis.delegate_keys_by_label("sam")
    sam_rt = genesis.runtime("sam")
    assert sam_labels["sam"] == sam_rt.delegate_key.key_id
    assert sam_labels["sam-node"] == sam_rt.delegate_key.key_id
    assert sam_labels["delegate-sam"] == sam_rt.delegate_key.key_id
    assert sam_labels["k-old"] == k_old_kid
    assert genesis.delegate_key_id("sam", "k-old") == k_old_kid
    assert genesis.delegate_key_id("sam", "sam") == sam_rt.delegate_key.key_id
    assert genesis.delegate_keys_by_label("acoustic-lab") == {}
    assert genesis.delegate_keys_by_label("issuer") == {}
    with pytest.raises(KeyError):
        genesis.delegate_key_id("sam", "no-such-label")

    # Build error 1: a label that maps to two keys on the same account (collides with runtime label "sam")
    dup_label_dir = tmp_path / "dup_actor" / "redteam-actor"
    write_actor_public_records(dup_label_dir, {"sam": k_old_rec})
    bad_seed = copy.deepcopy(raw_seed)
    bad_seed["extra_delegates"][0]["key_name"] = "sam"
    bad_bundle = read_public_directories(
        [dup_label_dir if p.name == "redteam-actor" else p for p in pub_dirs],
        expected_signers=SIGNER_NAMES,
        expected_validators=VALIDATOR_IDS,
        optional_actors=("redteam-actor",),
        signing_profile=SigningProfile.TEST_128F,
    )
    with pytest.raises(GenesisError, match="label|collision|multiple"):
        build_genesis(
            bad_seed,
            bad_bundle,
            peers_cfg,
            signing_profile=SigningProfile.TEST_128F,
        )

    # Build error 2: same key enrolled under two accounts
    bad_seed2 = copy.deepcopy(raw_seed)
    bad_seed2["extra_delegates"].append(
        {
            "holder_id": "redteam-actor",
            "key_name": "k-old",
            "owner_account_id": "alex",
            "demo_only": True,
            "optional": True,
        }
    )
    with pytest.raises(GenesisError, match="duplicate|multiple|enrolled"):
        build_genesis(
            bad_seed2,
            bundle,
            peers_cfg,
            signing_profile=SigningProfile.TEST_128F,
        )

    # Validation error: tampered genesis JSON enrolling same delegate key under two accounts
    tampered = genesis.to_dict()
    sam_del_entry = copy.deepcopy(tampered["accounts"]["sam"]["delegate_keys"][1])
    tampered["accounts"]["alex"]["delegate_keys"].append(sam_del_entry)
    tampered["accounts"]["alex"]["delegate_labels"]["k-old"] = sam_del_entry["key_id"]
    with pytest.raises(GenesisError):
        validate_genesis(tampered)


@pytest.mark.crypto
def test_standby_runtime_and_signer_cold_root_and_delegate_accessors(
    bootstrapped_genesis_128s: Path,
) -> None:
    """Standby runtime carries its delegate key id and no account binding; genesis provides
    cold_roots_for_account(X) and is_runtime_delegate_key(R, key_id)."""
    genesis = load(bootstrapped_genesis_128s)

    nomad = genesis.runtime("nomad")
    assert nomad.owner_account_id is None
    assert nomad.is_standby is True
    assert nomad.delegate_key_id == nomad.delegate_key.key_id
    assert genesis.account_for_runtime("nomad") is None

    # Nothing in any account can be mistaken for a binding to standby runtime nomad
    for acct in genesis.accounts.values():
        assert acct.runtime_id != "nomad"
        assert acct.node_id != "nomad-node"
        assert all(dk.key_id != nomad.delegate_key_id for dk in acct.delegate_keys)

    # Accessor 1: cold_roots_for_account(account_id)
    sam_roots = genesis.cold_roots_for_account("sam")
    assert len(sam_roots) == 1
    assert sam_roots[0].key_id == genesis.account("sam").cold_root_key.key_id  # type: ignore[union-attr]
    payee_roots = genesis.cold_roots_for_account("acoustic-lab")
    assert len(payee_roots) == 1
    assert payee_roots[0].suite_id == SUITE_SLH_DSA_128S
    assert genesis.cold_roots_for_account("issuer") == ()
    assert genesis.cold_roots_for_account("no-such-account") == ()

    # Accessor 2: is_runtime_delegate_key(runtime_id, key_id)
    assert genesis.is_runtime_delegate_key("nomad", nomad.delegate_key_id) is True
    assert genesis.is_runtime_delegate_key("nomad", nomad.adjudicator_key.key_id) is False
    assert genesis.is_runtime_delegate_key("nomad", genesis.runtime("sam").delegate_key_id) is False
    assert genesis.is_runtime_delegate_key("sam", genesis.runtime("sam").delegate_key_id) is True
    assert genesis.is_runtime_delegate_key("unknown-rt", nomad.delegate_key_id) is False


@pytest.mark.crypto
def test_seeded_publisher_module_procedure_rev1_and_zero_extra_cost(
    holder_cluster: Any,
    bootstrapped_genesis_128s: Path,
) -> None:
    """Publisher's module.procedure rev 1 is seeded at genesis with byte-exact fixture strings,
    accessible via seeded_procedures_for_account, costing zero extra blocks and zero cold signatures."""
    strings = json.loads(STRINGS_PATH.read_text(encoding="utf-8"))["strings"]
    acts = {act["id"]: act for act in json.loads(ACTS_PATH.read_text(encoding="utf-8"))["acts"]}
    grant = acts["act2"]["rights_grants"][0]

    # Measure publisher cold-root signature count before and after loading/building genesis
    before_stats = holder_cluster.cold.client.get_stats(account_id="maya")
    assert before_stats.ok and before_stats.stats is not None
    maya_sigs_before = before_stats.stats["signatures_by_owner"]["maya"]

    genesis = load(bootstrapped_genesis_128s)

    maya_procs = genesis.seeded_procedures_for_account("maya")
    assert len(maya_procs) == 1
    sp = maya_procs[0]
    assert sp.procedure_id == grant["id"]
    assert sp.revision == 1
    assert sp.publisher_authority_id == "maya"

    # Frozen record validators accept procedure, bom, and revision_header
    validated_proc = validate("module.procedure", sp.procedure)
    assert digest_text(record_digest("module.procedure", validated_proc)) == sp.procedure_digest
    validated_bom = validate("spine.bom", sp.bom)
    assert digest_text(record_digest("spine.bom", validated_bom)) == sp.bom_revision_digest
    assert validated_proc["bom_revision_digest"] == sp.bom_revision_digest
    assert validated_proc["code_digest"] == sp.code_digest

    validated_hdr = validate("spine.revision", sp.revision_header)
    assert validated_hdr["spine_class"] == "PROCEDURES"
    assert validated_hdr["object_id"] == sp.procedure_id
    assert validated_hdr["author_principal"] == "maya"
    assert validated_hdr["payload_digest"] == Store._payload_digest(sp.revision_payload)
    assert Store._revision_id(validated_hdr) == sp.revision_id

    # Exact byte-for-byte strings from scenarios/fixtures/
    assert sp.content["module_title"] == strings["module_title"]
    assert sp.content["module_address"] == strings["module_address"]
    assert sp.content["fee_amount"] == acts["act2"]["amounts"]["fee"]["micro"]
    assert sp.content["granted_actions"] == grant["granted_actions"]
    assert sp.content["denied_rights"] == grant["denied_rights"]
    assert sp.content["royalty_weights"] == grant["royalty_weights"]
    assert sp.content["upstream_weights"] == grant["upstream_weights"]

    # Non-publishers have no seeded procedures
    assert genesis.seeded_procedures_for_account("sam") == ()
    assert genesis.seeded_procedures_for_account("alex") == ()
    assert genesis.seeded_procedures_for_account("acoustic-lab") == ()
    assert genesis.seeded_procedures_for_account("issuer") == ()
    assert genesis.seeded_procedures_for_account("unknown-acct") == ()

    # Costs no block and no on-stage cold-root signature:
    # - height-0 initial_ledger_ops unchanged (3 ops: ISSUE sam, ISSUE alex, BOND_POST alex)
    # - publisher's cold-device signature counter unchanged (0 signatures spent for seeding)
    assert len(genesis.initial_ledger_ops) == 3
    assert len(genesis.to_dict()["accounts"]["maya"]["seeded_procedures"]) == 1
    after_stats = holder_cluster.cold.client.get_stats(account_id="maya")
    assert after_stats.ok and after_stats.stats is not None
    assert after_stats.stats["signatures_by_owner"]["maya"] == maya_sigs_before


@pytest.mark.crypto
def test_genesis_acceptances_verify_cold_root_signatures_and_refuse_unsigned_by_default(
    holder_cluster: HolderCluster,
    tmp_path: Path,
) -> None:
    """Bootstrap verifies cold-root 128s signatures on genesis acceptances and refuses missing or
    invalid signatures by default; unsigned commitments require explicit opt-in switch."""
    # Copy cold-device pub dir WITHOUT cold_acceptances.json for missing-signature tests.
    unsigned_cold_dir = tmp_path / "unsigned_cold" / "cold-device"
    shutil.copytree(holder_cluster.cold.pub_dir, unsigned_cold_dir)
    (unsigned_cold_dir / COLD_ACCEPTANCES_FILENAME).unlink()

    signed_pub_dirs = holder_cluster.pub_dirs_128f()
    unsigned_pub_dirs = [
        unsigned_cold_dir if p.name == "cold-device" else p for p in signed_pub_dirs
    ]
    unsigned_pub_csv = ",".join(str(p) for p in unsigned_pub_dirs)
    signed_pub_csv = ",".join(str(p) for p in signed_pub_dirs)

    # 1. Default CLI REFUSES when cold_acceptances.json is absent (no genesis written).
    out_refused = tmp_path / "gen_refused"
    proc_refused = _run_bootstrap_cli(
        [
            "--pub-dirs",
            unsigned_pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_refused),
            "--signing-profile",
            "test-128f",
        ]
    )
    assert proc_refused.returncode != 0
    assert not (out_refused / "genesis.json").exists()

    # 2. Explicit --allow-unsigned-acceptances succeeds when no signatures exist; load() still
    # refuses unsigned genesis unless allow_unsigned_acceptances=True is explicitly set.
    out_unsigned = tmp_path / "gen_unsigned"
    proc_unsigned = _run_bootstrap_cli(
        [
            "--pub-dirs",
            unsigned_pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_unsigned),
            "--signing-profile",
            "test-128f",
            "--allow-unsigned-acceptances",
        ]
    )
    assert proc_unsigned.returncode == 0, proc_unsigned.stdout
    with pytest.raises(GenesisError, match="unsigned|signature"):
        load(out_unsigned / "genesis.json")
    loaded_unsigned = load(out_unsigned / "genesis.json", allow_unsigned_acceptances=True)
    assert all(not acc.signed for acc in loaded_unsigned.initial_acceptances)
    assert loaded_unsigned.demo_flags.unsigned_acceptances_allowed is True

    # 3. Real 128s cold-root signatures pass under STRICT DEFAULT (no --allow-unsigned-acceptances).
    out_signed = tmp_path / "gen_signed"
    proc_signed = _run_bootstrap_cli(
        [
            "--pub-dirs",
            signed_pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_signed),
            "--signing-profile",
            "test-128f",
        ]
    )
    assert proc_signed.returncode == 0, f"stdout={proc_signed.stdout}\nstderr={proc_signed.stderr}"
    loaded_signed = load(out_signed / "genesis.json")
    assert len(loaded_signed.initial_acceptances) == 2
    assert all(acc.signed and acc.signature_block is not None for acc in loaded_signed.initial_acceptances)
    assert loaded_signed.demo_flags.unsigned_acceptances_allowed is False

    # 4. Tampered signature in cold_acceptances.json is REFUSED even if --allow-unsigned-acceptances is set!
    bad_cold_dir = tmp_path / "bad_cold" / "cold-device"
    shutil.copytree(holder_cluster.cold.pub_dir, bad_cold_dir)
    bad_acc_file = bad_cold_dir / COLD_ACCEPTANCES_FILENAME
    acc_doc = loads_strict(bad_acc_file.read_bytes(), reject_noncanonical=True)
    first_key = sorted(acc_doc["acceptances"])[0]
    sig_hex = acc_doc["acceptances"][first_key]["signature"]["sig"]
    flipped = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    acc_doc["acceptances"][first_key]["signature"]["sig"] = flipped
    bad_acc_file.write_bytes(dumps(acc_doc))

    bad_pub_csv = ",".join(str(bad_cold_dir if p.name == "cold-device" else p) for p in signed_pub_dirs)
    out_tampered = tmp_path / "gen_tampered"
    proc_tampered = _run_bootstrap_cli(
        [
            "--pub-dirs",
            bad_pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_tampered),
            "--signing-profile",
            "test-128f",
            "--allow-unsigned-acceptances",
        ]
    )
    assert proc_tampered.returncode != 0
    assert not (out_tampered / "genesis.json").exists()

    # 5. Tampered signature inside genesis.json itself is refused by validate_genesis / load.
    bad_gen = loaded_signed.to_dict()
    gen_sig = bad_gen["initial_acceptances"][0]["signature"]["sig"]
    bad_gen["initial_acceptances"][0]["signature"]["sig"] = (
        ("0" if gen_sig[0] != "0" else "1") + gen_sig[1:]
    )
    with pytest.raises(GenesisError, match="signature"):
        validate_genesis(bad_gen)


@pytest.mark.unit
def test_pending_contract_shim_removed_frozen_digest_tags() -> None:
    """All five digest tags frozen in wwaa_core.dst are removed from _pending_contract.py."""
    frozen_tag_names = (
        "GENESIS_DIGEST_TAG",
        "GENESIS_EXECUTION_DOMAIN_TAG",
        "GENESIS_POLICY_ROOT_TAG",
        "GENESIS_CHECKPOINT_ANCHOR_TAG",
        "GENESIS_ACCEPTANCE_TAG",
    )
    for name in frozen_tag_names:
        assert not hasattr(_pending_contract, name), f"{name} must be removed from _pending_contract"

    assert genesis_mod.GENESIS_DIGEST_TAG == tag_for("genesis")
    assert genesis_mod.GENESIS_EXECUTION_DOMAIN_TAG == tag_for("execution_domain")
    assert genesis_mod.GENESIS_POLICY_ROOT_TAG == tag_for("genesis.policy_root")
    assert genesis_mod.GENESIS_CHECKPOINT_ANCHOR_TAG == tag_for("genesis.checkpoint_anchor")
    assert genesis_mod.GENESIS_ACCEPTANCE_TAG == tag_for("genesis.acceptance")


@pytest.mark.unit
def test_spine_payload_tag_uses_frozen_dst_byte_identical() -> None:
    """Bootstrap hashes seeded procedure payloads under frozen tag_for('spine.payload')."""
    assert genesis_mod.SPINE_PAYLOAD_TAG == tag_for("spine.payload")
    assert genesis_mod.SPINE_PAYLOAD_TAG.encode("ascii") == b"wwaa-poc/v1/spine.payload"
    sample = {"procedure_id": "maya-turnover-v1", "revision": "1"}
    assert genesis_mod._derive_spine_payload_digest(sample) == Store._payload_digest(sample)

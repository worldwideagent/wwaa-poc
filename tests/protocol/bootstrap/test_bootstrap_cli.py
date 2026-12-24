"""Subprocess tests for ``python -m wwaa_services.bootstrap`` one-shot properties."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F
from wwaa_core.vouch.holds import HOLD_RULES_VERSION
from wwaa_services.bootstrap import load
from wwaa_services.bootstrap.__main__ import main as bootstrap_main
from wwaa_services.bootstrap.pub_reader import SIGNER_PUBLIC_FILENAME

from tests.protocol.bootstrap.conftest import (
    PEERS_PATH,
    SEED_PATH,
    HolderCluster,
    assert_no_secret_bytes,
)


def _run_cli(
    args: list[str],
    *,
    env_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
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
    ):
        env.pop(key, None)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-m", "wwaa_services.bootstrap", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


@pytest.mark.crypto
def test_bootstrap_determinism_mode_0444_idempotence_and_no_secret_leak(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    pub_csv = ",".join(str(p) for p in holder_cluster.pub_dirs_128s())

    # Run 1 into dir_a
    dir_a = tmp_path / "gen_a"
    proc_a = _run_cli(
        [
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(dir_a),
        ]
    )
    assert proc_a.returncode == 0, f"stdout={proc_a.stdout}\nstderr={proc_a.stderr}"
    log_a = json.loads(proc_a.stdout.strip())
    assert log_a["ok"] is True
    assert log_a["event"] == "genesis_written"

    genesis_a = dir_a / "genesis.json"
    assert genesis_a.is_file()
    mode = stat.S_IMODE(genesis_a.stat().st_mode)
    assert mode == 0o444, f"expected mode 0444, got {oct(mode)}"
    bytes_a = genesis_a.read_bytes()

    # No secret-key byte from ANY keys directory appears in genesis.json
    assert_no_secret_bytes(bytes_a, holder_cluster.all_secrets)

    # Run 2 into dir_b with reversed pub_dirs order -> byte-identical determinism!
    dir_b = tmp_path / "gen_b"
    reversed_csv = ",".join(str(p) for p in reversed(holder_cluster.pub_dirs_128s()))
    proc_b = _run_cli(
        [
            "--pub-dirs",
            reversed_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(dir_b),
        ]
    )
    assert proc_b.returncode == 0, proc_b.stdout
    bytes_b = (dir_b / "genesis.json").read_bytes()
    assert bytes_a == bytes_b

    # Run 3 against dir_a again -> idempotent: exits 0, file inode & bytes untouched
    stat_before = genesis_a.stat()
    proc_again = _run_cli(
        [
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(dir_a),
        ]
    )
    assert proc_again.returncode == 0, proc_again.stdout
    log_again = json.loads(proc_again.stdout.strip())
    assert log_again["event"] == "genesis_unchanged"
    assert log_again["genesis_digest"] == log_a["genesis_digest"]
    stat_after = genesis_a.stat()
    assert stat_after.st_ino == stat_before.st_ino
    assert stat_after.st_mtime_ns == stat_before.st_mtime_ns
    assert genesis_a.read_bytes() == bytes_a


@pytest.mark.crypto
def test_bootstrap_names_the_hold_rules_of_an_old_genesis(holder_cluster: HolderCluster, tmp_path: Path) -> None:
    """An old volume is refused with its real reason, and nothing in it is changed."""
    args = [
        "--pub-dirs",
        ",".join(str(p) for p in holder_cluster.pub_dirs_128s()),
        "--seed",
        str(SEED_PATH),
        "--peers-file",
        str(PEERS_PATH),
        "--genesis-dir",
        str(tmp_path),
    ]
    assert _run_cli(args).returncode == 0
    genesis_file = tmp_path / "genesis.json"
    document = json.loads(genesis_file.read_bytes())
    assert document["ledger"].pop("hold_rules_version") == HOLD_RULES_VERSION
    old = dumps(document)
    genesis_file.unlink()
    genesis_file.write_bytes(old)

    refused = _run_cli(args)
    assert refused.returncode != 0
    log = json.loads(refused.stdout.strip())
    assert (log["ok"], log["event"], log["error_type"]) == (False, "genesis_error", "HoldRulesError")
    assert "made under other hold rules" in log["error"] and "start a new stack with fresh volumes" in log["error"]
    # The command depends on how the stack was started; a wrong one deletes the data of another stack.
    assert "make " not in log["error"]
    assert genesis_file.read_bytes() == old

    # A file that is no genesis at all is a conflict, not an old history, and never a crash.
    for other in (b"[]", b"null", b'"text"', b"{}", b"not json"):
        genesis_file.unlink()
        genesis_file.write_bytes(other)
        refused = _run_cli(args)
        assert refused.returncode != 0 and "Traceback" not in refused.stderr
        assert json.loads(refused.stdout.strip())["event"] == "genesis_conflict"
        assert genesis_file.read_bytes() == other


@pytest.mark.crypto
def test_bootstrap_refuses_to_replace_existing_genesis_on_different_inputs(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    pub_csv = ",".join(str(p) for p in holder_cluster.pub_dirs_128s())
    out_dir = tmp_path / "gen_replace"

    first = _run_cli(
        [
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_dir),
        ]
    )
    assert first.returncode == 0
    genesis_file = out_dir / "genesis.json"
    original_bytes = genesis_file.read_bytes()

    # Different input (--demo-hooks enabled) MUST refuse and preserve existing file
    second = _run_cli(
        [
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_dir),
            "--demo-hooks",
        ]
    )
    assert second.returncode != 0
    log_err = json.loads(second.stdout.strip())
    assert log_err["ok"] is False
    assert log_err["event"] == "genesis_conflict"
    assert genesis_file.read_bytes() == original_bytes


@pytest.mark.crypto
def test_bootstrap_refuses_secret_looking_input_and_names_offending_file(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    bad_signer = tmp_path / "sam-signer"
    shutil.copytree(holder_cluster.signers["sam-signer"].pub_dir, bad_signer)
    bad_file = bad_signer / SIGNER_PUBLIC_FILENAME
    doc = loads_strict(bad_file.read_bytes(), reject_noncanonical=True)
    doc["delegate"]["key"]["public_key"] = "ff" * SIG_SUITES[SUITE_SLH_DSA_128F].secret_key_len
    bad_file.write_bytes(dumps(doc))

    dirs = [bad_signer if p.name == "sam-signer" else p for p in holder_cluster.pub_dirs_128s()]
    out_dir = tmp_path / "gen_bad"
    proc = _run_cli(
        [
            "--pub-dirs",
            ",".join(str(p) for p in dirs),
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_dir),
        ]
    )
    assert proc.returncode != 0
    log_err = json.loads(proc.stdout.strip())
    assert log_err["ok"] is False
    assert log_err["event"] == "genesis_error"
    assert str(bad_file) in log_err["error"]
    assert "secret-key length" in log_err["error"]
    assert not (out_dir / "genesis.json").exists()


@pytest.mark.crypto
def test_bootstrap_env_vars_and_inline_peers_match_cli_flags(
    holder_cluster: HolderCluster, tmp_path: Path, bootstrapped_genesis_128s: Path
) -> None:
    out_dir = tmp_path / "gen_env"
    proc = _run_cli(
        [],
        env_overrides={
            "WWAA_PUB_DIRS": ",".join(str(p) for p in holder_cluster.pub_dirs_128s()),
            "WWAA_SEED_FILE": str(SEED_PATH),
            "WWAA_PEERS": PEERS_PATH.read_text(encoding="utf-8"),
            "WWAA_GENESIS_DIR": str(out_dir),
        },
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert (out_dir / "genesis.json").read_bytes() == bootstrapped_genesis_128s.read_bytes()
    loaded = load(out_dir / "genesis.json")
    assert loaded.demo_flags.hooks_enabled is False


@pytest.mark.crypto
def test_bootstrap_pub_root_matches_pub_dirs(
    holder_cluster: HolderCluster, tmp_path: Path, bootstrapped_genesis_128s: Path
) -> None:
    pub_root = tmp_path / "pub_root"
    pub_root.mkdir()
    for pdir in holder_cluster.pub_dirs_128s():
        shutil.copytree(pdir, pub_root / pdir.name)
    out_file = tmp_path / "out" / "genesis.json"
    rc = bootstrap_main(
        [
            "--pub-root",
            str(pub_root),
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--output",
            str(out_file),
        ]
    )
    assert rc == 0
    assert out_file.read_bytes() == bootstrapped_genesis_128s.read_bytes()


@pytest.mark.unit
def test_bootstrap_does_not_import_secret_crypto_module() -> None:
    """Bootstrap holds no key and must never import ``wwaa_core.crypto_pq.secret``."""
    code = (
        "import sys, wwaa_services.bootstrap, wwaa_services.bootstrap.__main__; "
        "assert 'wwaa_core.crypto_pq.secret' not in sys.modules, 'secret crypto imported!'; "
        "print('ok')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert proc.stdout.strip() == "ok"

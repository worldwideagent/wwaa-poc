"""A ledger service does not run on a history that was made under other hold rules."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from wwaa_core.canonical import dumps
from wwaa_ledger.journal import Journal
from wwaa_services.ledger_node.__main__ import main

from .conftest import SessionCryptoRig

pytestmark = pytest.mark.ledger


def _arguments(role: str, folder: Path, genesis: Path, keys: Path) -> list[str]:
    arguments = [role, "--data-dir", str(folder / "data"), "--genesis-path", str(genesis), "--bind-address", "127.0.0.1"]
    if role == "validator":
        arguments += ["--validator-id", "validator-1", "--keys-dir", str(keys), "--pub-dir", str(folder / "pub")]
    return arguments


@pytest.mark.parametrize("role", ["sequencer", "validator"])
def test_service_names_the_hold_rules_of_an_old_genesis(
    crypto_rig: SessionCryptoRig, tmp_path: Path, capsys: pytest.CaptureFixture[str], role: str
) -> None:
    document = json.loads(crypto_rig.genesis_128f.canonical_bytes)
    del document["ledger"]["hold_rules_version"]
    genesis = tmp_path / "genesis.json"
    genesis.write_bytes(dumps(document))
    keys = crypto_rig.val_keys_128s["validator-1"]
    assert main(_arguments(role, tmp_path, genesis, keys)) == 2
    printed = capsys.readouterr().err
    assert f"ledger_node {role} cannot run: genesis.ledger.hold_rules_version is missing" in printed
    assert "start a new stack with fresh volumes" in printed and "Traceback" not in printed


@pytest.mark.parametrize(("role", "name"), [("sequencer", "sequencer.sqlite3"), ("validator", "replica.sqlite3")])
def test_service_refuses_an_old_journal_beside_a_new_genesis(
    crypto_rig: SessionCryptoRig, tmp_path: Path, capsys: pytest.CaptureFixture[str], role: str, name: str
) -> None:
    genesis = tmp_path / "genesis.json"
    genesis.write_bytes(crypto_rig.genesis_128s.canonical_bytes)
    (tmp_path / "data").mkdir()
    path = tmp_path / "data" / name
    Journal.open(path).close()
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 0")
    connection.close()
    assert main(_arguments(role, tmp_path, genesis, crypto_rig.val_keys_128s["validator-1"])) == 2
    assert "this journal was written under hold rules without a version" in capsys.readouterr().err

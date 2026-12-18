"""Tests for strict public-record reading and refusal of secret-looking material."""

from __future__ import annotations

import copy
import json
import os
import shutil
from pathlib import Path

import pytest
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import (
    KEM_SUITES,
    SIG_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap.pub_reader import (
    COLD_PUBLIC_FILENAME,
    SIGNER_PUBLIC_FILENAME,
    VALIDATOR_PUBLIC_FILENAME,
    PublicRecordError,
    read_cold_device_public_record,
    read_public_directories,
    read_signer_public_record,
    read_validator_public_record,
)

from tests.protocol.bootstrap.conftest import SIGNER_NAMES, VALIDATOR_IDS, HolderCluster


def _copy_dir(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


@pytest.mark.crypto
def test_reads_real_signer_cold_and_validator_public_records(holder_cluster: HolderCluster) -> None:
    bundle = read_public_directories(
        holder_cluster.pub_dirs_128s(include_redteam=True),
        expected_signers=SIGNER_NAMES,
        expected_validators=VALIDATOR_IDS,
        optional_actors=("redteam-actor",),
        signing_profile=SigningProfile.PRODUCTION_128S,
    )
    assert set(bundle.signers) == set(SIGNER_NAMES)
    assert set(bundle.validators) == set(VALIDATOR_IDS)
    assert "sam" in bundle.cold_device.owners
    assert "acoustic-lab" in bundle.cold_device.owners
    assert "redteam-actor" in bundle.actors
    assert "k-old" in bundle.actors["redteam-actor"].keys


@pytest.mark.crypto
def test_refuses_secret_key_length_in_signer_cold_and_validator(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    # 1. Signer delegate with 64-byte secret-key length
    sdir = _copy_dir(holder_cluster.signers["sam-signer"].pub_dir, tmp_path / "sam-signer")
    sfile = sdir / SIGNER_PUBLIC_FILENAME
    doc = loads_strict(sfile.read_bytes(), reject_noncanonical=True)
    doc["delegate"]["key"]["public_key"] = "ab" * SIG_SUITES[SUITE_SLH_DSA_128F].secret_key_len
    sfile.write_bytes(dumps(doc))
    with pytest.raises(PublicRecordError) as exc_info:
        read_signer_public_record(sdir)
    assert exc_info.value.path == sfile
    assert SIGNER_PUBLIC_FILENAME in str(exc_info.value)
    assert "secret-key length" in str(exc_info.value)

    # 2. Signer KEM with 19,888-byte FrodoKEM secret-key length
    sdir2 = _copy_dir(holder_cluster.signers["alex-signer"].pub_dir, tmp_path / "alex-signer")
    sfile2 = sdir2 / SIGNER_PUBLIC_FILENAME
    doc2 = loads_strict(sfile2.read_bytes(), reject_noncanonical=True)
    doc2["kem"]["key"]["public_key"] = "cd" * KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].secret_key_len
    sfile2.write_bytes(dumps(doc2))
    with pytest.raises(PublicRecordError) as exc_info2:
        read_signer_public_record(sdir2)
    assert exc_info2.value.path == sfile2
    assert "secret-key length" in str(exc_info2.value)

    # 3. Cold device with 64-byte SLH-DSA-128s secret-key length
    cdir = _copy_dir(holder_cluster.cold.pub_dir, tmp_path / "cold-device")
    cfile = cdir / COLD_PUBLIC_FILENAME
    cdoc = loads_strict(cfile.read_bytes(), reject_noncanonical=True)
    cdoc["sam"]["key"]["public_key"] = "ef" * SIG_SUITES[SUITE_SLH_DSA_128S].secret_key_len
    cfile.write_bytes(dumps(cdoc))
    with pytest.raises(PublicRecordError) as exc_info3:
        read_cold_device_public_record(cdir)
    assert exc_info3.value.path == cfile
    assert COLD_PUBLIC_FILENAME in str(exc_info3.value)
    assert "secret-key length" in str(exc_info3.value)

    # 4. Validator with 64-byte secret-key length
    vdir = _copy_dir(holder_cluster.validators_128s.pub_dirs["validator-1"], tmp_path / "validator-1")
    vfile = vdir / VALIDATOR_PUBLIC_FILENAME
    vdoc = loads_strict(vfile.read_bytes(), reject_noncanonical=True)
    vdoc["key"]["public_key"] = "11" * SIG_SUITES[SUITE_SLH_DSA_128S].secret_key_len
    vfile.write_bytes(dumps(vdoc))
    with pytest.raises(PublicRecordError) as exc_info4:
        read_validator_public_record(vdir, expected_validator_id="validator-1")
    assert exc_info4.value.path == vfile
    assert VALIDATOR_PUBLIC_FILENAME in str(exc_info4.value)
    assert "secret-key length" in str(exc_info4.value)


@pytest.mark.crypto
def test_refuses_unexpected_fields_secret_fields_and_wrong_lengths(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    # Secret field name injected
    sdir = _copy_dir(holder_cluster.signers["sam-signer"].pub_dir, tmp_path / "secret-field")
    sfile = sdir / SIGNER_PUBLIC_FILENAME
    doc = loads_strict(sfile.read_bytes(), reject_noncanonical=True)
    doc["delegate"]["secret_key"] = "00" * 64
    sfile.write_bytes(dumps(doc))
    with pytest.raises(PublicRecordError) as exc_info:
        read_signer_public_record(sdir)
    assert exc_info.value.path == sfile
    assert "secret" in str(exc_info.value).lower()

    # Unexpected non-secret field injected
    sdir2 = _copy_dir(holder_cluster.signers["sam-signer"].pub_dir, tmp_path / "extra-field")
    sfile2 = sdir2 / SIGNER_PUBLIC_FILENAME
    doc2 = loads_strict(sfile2.read_bytes(), reject_noncanonical=True)
    doc2["delegate"]["extra"] = "nope"
    sfile2.write_bytes(dumps(doc2))
    with pytest.raises(PublicRecordError) as exc_info2:
        read_signer_public_record(sdir2)
    assert exc_info2.value.path == sfile2
    assert "unexpected" in str(exc_info2.value)

    # Wrong non-secret key length (31 bytes)
    vdir = _copy_dir(holder_cluster.validators_128s.pub_dirs["validator-1"], tmp_path / "wrong-len")
    vfile = vdir / VALIDATOR_PUBLIC_FILENAME
    vdoc = loads_strict(vfile.read_bytes(), reject_noncanonical=True)
    vdoc["key"]["public_key"] = "aa" * 31
    vfile.write_bytes(dumps(vdoc))
    with pytest.raises(PublicRecordError) as exc_info3:
        read_validator_public_record(vdir, expected_validator_id="validator-1")
    assert exc_info3.value.path == vfile
    assert "wrong length" in str(exc_info3.value)


@pytest.mark.crypto
def test_refuses_unexpected_files_symlinks_noncanonical_and_key_id_mismatch(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    # Unexpected secret file in pub dir names the offending file
    sdir = _copy_dir(holder_cluster.signers["sam-signer"].pub_dir, tmp_path / "extra-file")
    rogue = sdir / "delegate.key"
    rogue.write_text('{"secret_key":"00"}', encoding="utf-8")
    with pytest.raises(PublicRecordError) as exc_info:
        read_signer_public_record(sdir)
    assert exc_info.value.path == rogue
    assert "delegate.key" in str(exc_info.value)

    # Symlink to a secret file in pub dir
    sdir_sym = tmp_path / "sym-dir"
    sdir_sym.mkdir()
    os.symlink(
        holder_cluster.signers["sam-signer"].pub_dir / SIGNER_PUBLIC_FILENAME,
        sdir_sym / SIGNER_PUBLIC_FILENAME,
    )
    with pytest.raises(PublicRecordError, match="symlink") as exc_sym:
        read_signer_public_record(sdir_sym)
    assert exc_sym.value.path == sdir_sym / SIGNER_PUBLIC_FILENAME

    # Non-canonical JSON (pretty-printed whitespace)
    vdir = _copy_dir(holder_cluster.validators_128s.pub_dirs["validator-2"], tmp_path / "noncanon")
    vfile = vdir / VALIDATOR_PUBLIC_FILENAME
    vdoc = loads_strict(vfile.read_bytes(), reject_noncanonical=True)
    vfile.write_text(json.dumps(vdoc, indent=2), encoding="utf-8")
    with pytest.raises(PublicRecordError, match="non-canonical") as exc_nc:
        read_validator_public_record(vdir, expected_validator_id="validator-2")
    assert exc_nc.value.path == vfile

    # Tampered key_id
    vdir2 = _copy_dir(holder_cluster.validators_128s.pub_dirs["validator-3"], tmp_path / "bad-kid")
    vfile2 = vdir2 / VALIDATOR_PUBLIC_FILENAME
    vdoc2 = copy.deepcopy(loads_strict(vfile2.read_bytes(), reject_noncanonical=True))
    vdoc2["key_id"] = "s512:" + ("00" * 64)
    vfile2.write_bytes(dumps(vdoc2))
    with pytest.raises(PublicRecordError, match="mismatch") as exc_kid:
        read_validator_public_record(vdir2, expected_validator_id="validator-3")
    assert exc_kid.value.path == vfile2


@pytest.mark.crypto
def test_refuses_128f_validator_under_production_profile_and_duplicate_keys_across_holders(
    holder_cluster: HolderCluster, tmp_path: Path
) -> None:
    # 128f validator rejected under PRODUCTION_128S
    with pytest.raises(PublicRecordError, match="suite_id"):
        read_validator_public_record(
            holder_cluster.validators_128f.pub_dirs["validator-1"],
            expected_validator_id="validator-1",
            signing_profile=SigningProfile.PRODUCTION_128S,
        )

    # Duplicate key across two validators refused
    dup_v2 = tmp_path / "validator-2"
    dup_v2.mkdir()
    v1_doc = loads_strict(
        (holder_cluster.validators_128s.pub_dirs["validator-1"] / VALIDATOR_PUBLIC_FILENAME).read_bytes(),
        reject_noncanonical=True,
    )
    v1_doc["validator_id"] = "validator-2"
    (dup_v2 / VALIDATOR_PUBLIC_FILENAME).write_bytes(dumps(v1_doc))

    dirs = [
        p if p.name != "validator-2" else dup_v2
        for p in holder_cluster.pub_dirs_128s()
    ]
    with pytest.raises(PublicRecordError, match="duplicate key_id"):
        read_public_directories(
            dirs,
            expected_signers=SIGNER_NAMES,
            expected_validators=VALIDATOR_IDS,
            signing_profile=SigningProfile.PRODUCTION_128S,
        )

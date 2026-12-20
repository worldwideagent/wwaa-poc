"""Unit tests for tools/image_check.py, deploy/images/build.py and contents.lock.json.

Pure-Python checks that run inside the offline app-test container (no Docker CLI).
"""
from __future__ import annotations

import copy
import importlib.util
import os

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _load(name: str, relative: str):
    path = os.path.join(ROOT, relative)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_contents_lock_matches_declared_image_policies():
    checker = _load("image_check", "tools/image_check.py")
    lock = checker.load_lock(ROOT)
    assert lock["schema"] == "wwaa-poc/image-contents-lock/v1"
    images = lock["images"]
    assert set(images) == set(checker.IMAGE_POLICIES)

    for key, policy in checker.IMAGE_POLICIES.items():
        entry = images[key]
        assert entry["image"] == policy["tag"]
        forbidden = set(policy["forbidden"])
        # No locked top-level package may appear in that image's forbidden set.
        assert forbidden.isdisjoint(set(entry["project_packages"]))
        if policy["allow_liboqs"]:
            assert len(entry["liboqs_files"]) > 0
        else:
            assert entry["liboqs_files"] == []

    # Signer must have no web framework in its pip freeze and no node/ledger service code.
    signer_pip = {line.split("==", 1)[0].lower() for line in images["signer"]["pip_freeze"]}
    assert signer_pip.isdisjoint({"fastapi", "starlette", "uvicorn", "httpx", "jinja2", "pydantic"})
    assert set(images["signer"]["wwaa_services_subpackages"]) <= {"isolated_signer", "cold_device", "bootstrap"}

    assert images["verify2"]["project_packages"] == ["wwaa_verify2"]
    assert images["verify2"]["pip_freeze"] == []

    # Each app image has exactly its own app package plus wwaa_app_sdk.
    for key, own_pkg in (
        ("app-wwaaa-client", "wwaaa_client"),
        ("app-openstay-host", "openstay_host"),
        ("app-nomad-client", "nomad_client"),
        ("app-turnover-oracle", "turnover_oracle"),
    ):
        assert images[key]["project_packages"] == sorted([own_pkg, "wwaa_app_sdk"])
        assert images[key]["liboqs_files"] == []

    # Harness has only scenarios and no liboqs.
    assert images["harness"]["project_packages"] == ["scenarios"]
    assert images["harness"]["liboqs_files"] == []


def test_compare_snapshot_passes_clean_and_catches_every_violation_class():
    checker = _load("image_check", "tools/image_check.py")
    lock = checker.load_lock(ROOT)

    # Clean protocol snapshot passes.
    proto_lock = lock["images"]["protocol"]
    proto_policy = checker.IMAGE_POLICIES["protocol"]
    clean = {
        "uid": proto_policy["expected_uid"],
        "gid": proto_policy["expected_uid"],
        "project_packages": list(proto_lock["project_packages"]),
        "wwaa_services_subpackages": list(proto_lock["wwaa_services_subpackages"]),
        "forbidden_found": [],
        "pip_freeze": list(proto_lock["pip_freeze"]),
        "liboqs_files": list(proto_lock["liboqs_files"]),
    }
    assert checker.compare_snapshot("protocol", clean, proto_lock, proto_policy) == []

    # Planted forbidden app import in protocol image fails.
    bad_forbidden = copy.deepcopy(clean)
    bad_forbidden["forbidden_found"] = ["openstay_host"]
    bad_forbidden["project_packages"].append("openstay_host")
    errs = checker.compare_snapshot("protocol", bad_forbidden, proto_lock, proto_policy)
    assert any("forbidden modules" in e and "openstay_host" in e for e in errs)
    assert any("project_packages drift" in e for e in errs)

    # Missing liboqs in protocol image fails.
    bad_no_oqs = copy.deepcopy(clean)
    bad_no_oqs["liboqs_files"] = []
    errs = checker.compare_snapshot("protocol", bad_no_oqs, proto_lock, proto_policy)
    assert any("expected liboqs" in e for e in errs)

    # Unexpected pip package fails.
    bad_pip = copy.deepcopy(clean)
    bad_pip["pip_freeze"].append("extra-pkg==1.0.0")
    errs = checker.compare_snapshot("protocol", bad_pip, proto_lock, proto_policy)
    assert any("pip_freeze drift" in e for e in errs)

    # liboqs present inside an application image fails.
    app_lock = lock["images"]["app-wwaaa-client"]
    app_policy = checker.IMAGE_POLICIES["app-wwaaa-client"]
    bad_app = {
        "uid": app_policy["expected_uid"],
        "gid": app_policy["expected_uid"],
        "project_packages": list(app_lock["project_packages"]),
        "wwaa_services_subpackages": [],
        "forbidden_found": [],
        "pip_freeze": list(app_lock["pip_freeze"]),
        "liboqs_files": ["/opt/oqs/lib/liboqs.so"],
    }
    errs = checker.compare_snapshot("app-wwaaa-client", bad_app, app_lock, app_policy)
    assert any("forbidden liboqs" in e for e in errs)

    # Wrong non-root UID fails.
    bad_uid = copy.deepcopy(clean)
    bad_uid["uid"] = 0
    errs = checker.compare_snapshot("protocol", bad_uid, proto_lock, proto_policy)
    assert any("uid" in e for e in errs)


def test_planted_violation_fixtures_exist():
    checker = _load("image_check", "tools/image_check.py")
    assert len(checker.PLANTED_VIOLATIONS) >= 1
    for canary in checker.PLANTED_VIOLATIONS:
        assert os.path.isfile(os.path.join(ROOT, canary["dockerfile"]))
        assert canary["policy_key"] in checker.IMAGE_POLICIES


def test_image_builder_uses_pull_false_and_covers_all_final_images():
    builder = _load("image_build", "deploy/images/build.py")
    specs = builder.image_specs(ROOT, "wwaa-poc", "python:3.12-slim", include_stub=False)
    tags = [spec["tag"] for spec in specs]
    for required in (
        "wwaa-poc/signer:local",
        "wwaa-poc/protocol:local",
        "wwaa-poc/verify2:local",
        "wwaa-poc/app-wwaaa-client:local",
        "wwaa-poc/app-openstay-host:local",
        "wwaa-poc/app-nomad-client:local",
        "wwaa-poc/app-turnover-oracle:local",
        "wwaa-poc/harness:local",
        "wwaa-poc/edge:local",
        "wwaa-poc/vol-init:local",
    ):
        assert required in tags
    for spec in specs:
        assert os.path.isfile(os.path.join(ROOT, str(spec["dockerfile"])))
        cmd = builder.build_command(spec)
        assert "--pull=false" in cmd

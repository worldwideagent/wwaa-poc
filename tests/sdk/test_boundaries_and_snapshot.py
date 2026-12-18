"""Boundary, isolation, AST, and OpenAPI snapshot equality tests for wwaa_app_sdk.

Runs in ``wwaa-poc/app-test:local`` where ``protocol/`` is NOT mounted.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from wwaa_app_sdk import (
    OPENAPI_SNAPSHOT_PATH,
    OPERATIONS,
    AgentClient,
    GeneratedApi,
    MoneyAmount,
    load_openapi_snapshot,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_DIR = REPO_ROOT / "sdk" / "wwaa_app_sdk"
STUB_DIR = REPO_ROOT / "tests" / "stubnode"
PROTOCOL_SNAPSHOT = REPO_ROOT / "protocol" / "schemas" / "openapi" / "local_agent_api.v1.openapi.json"

ALLOWED_SDK_EXTERNAL = frozenset({"httpx", "pydantic", "wwaa_app_sdk"})
FORBIDDEN_SDK_IMPORTS = frozenset(
    {
        "hashlib",
        "hmac",
        "secrets",
        "oqs",
        "cryptography",
        "nacl",
        "rfc8785",
        "importlib",
        "wwaa_core",
        "wwaa_ledger",
        "wwaa_services",
        "wwaa_verify2",
    }
)
FORBIDDEN_CALL_NAMES = frozenset(
    {
        "blake2b",
        "blake2s",
        "canonicalise",
        "canonicalize",
        "crc32",
        "decap_secret",
        "encap_secret",
        "eval",
        "exec",
        "generate_keypair",
        "hash",
        "sha256",
        "sha512",
        "shake_128",
        "shake_256",
        "sign",
        "sign_with_ctx_str",
        "uuid3",
        "uuid5",
        "verify",
        "__import__",
    }
)


@pytest.mark.unit
@pytest.mark.boundary
def test_protocol_packages_are_not_importable_in_sdk_test_container() -> None:
    for mod in ("wwaa_core", "wwaa_ledger", "wwaa_services", "wwaa_verify2", "oqs", "rfc8785"):
        assert importlib.util.find_spec(mod) is None, f"{mod} must not exist in app-test"


@pytest.mark.unit
@pytest.mark.boundary
def test_sdk_openapi_snapshot_copy_equals_protocol_snapshot_byte_for_byte() -> None:
    assert OPENAPI_SNAPSHOT_PATH.is_file()
    assert PROTOCOL_SNAPSHOT.is_file()
    assert OPENAPI_SNAPSHOT_PATH.read_bytes() == PROTOCOL_SNAPSHOT.read_bytes()


@pytest.mark.unit
@pytest.mark.boundary
def test_sdk_covers_every_operation_id_in_snapshot() -> None:
    snapshot = load_openapi_snapshot()
    snapshot_ops: set[str] = set()
    for path_item in snapshot["paths"].values():
        for method, op in path_item.items():
            if method.lower() in {"get", "post", "put", "patch", "delete"}:
                snapshot_ops.add(op["operationId"])

    assert set(OPERATIONS.keys()) == snapshot_ops
    for op_id in snapshot_ops:
        assert callable(getattr(GeneratedApi, op_id, None)), f"GeneratedApi missing {op_id}"
        assert callable(getattr(AgentClient, op_id, None)), f"AgentClient missing {op_id}"


@pytest.mark.unit
@pytest.mark.boundary
def test_sdk_ast_only_imports_httpx_pydantic_stdlib_and_never_hashes_or_signs() -> None:
    stdlib = set(sys.stdlib_module_names)
    py_files = sorted(SDK_DIR.rglob("*.py"))
    assert py_files, "expected Python files under sdk/wwaa_app_sdk"

    findings: list[str] = []
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_SDK_IMPORTS or root not in (stdlib | ALLOWED_SDK_EXTERNAL):
                        findings.append(f"{path.name}:{node.lineno}: disallowed import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".")[0]
                if root in FORBIDDEN_SDK_IMPORTS or root not in (stdlib | ALLOWED_SDK_EXTERNAL):
                    findings.append(f"{path.name}:{node.lineno}: disallowed import {node.module}")
                for alias in node.names:
                    if f"{node.module}.{alias.name}" in {
                        "zlib.crc32",
                        "uuid.uuid3",
                        "uuid.uuid5",
                        "socket.AF_UNIX",
                    }:
                        findings.append(f"{path.name}:{node.lineno}: disallowed symbol {node.module}.{alias.name}")
            elif isinstance(node, ast.Call):
                func = node.func
                leaf = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
                if leaf in FORBIDDEN_CALL_NAMES:
                    findings.append(f"{path.name}:{node.lineno}: forbidden call {leaf}")
                if leaf in {"dump", "dumps", "JSONEncoder"}:
                    for kw in node.keywords:
                        if kw.arg == "sort_keys" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            findings.append(f"{path.name}:{node.lineno}: sort_keys=True canonicalisation forbidden")
            elif isinstance(node, ast.Attribute) and node.attr in {"AF_UNIX", "private_key", "secret_key"}:
                findings.append(f"{path.name}:{node.lineno}: forbidden attribute {node.attr}")
            elif isinstance(node, ast.Name) and node.id in {"private_key", "secret_key"}:
                findings.append(f"{path.name}:{node.lineno}: forbidden identifier {node.id}")

    assert not findings, "SDK AST violations:\n" + "\n".join(findings)


@pytest.mark.unit
@pytest.mark.boundary
def test_stubnode_imports_nothing_from_protocol() -> None:
    forbidden = frozenset({"protocol", "wwaa_core", "wwaa_ledger", "wwaa_services", "wwaa_verify2", "oqs"})
    for path in sorted(STUB_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden, f"{path}: imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden, f"{path}: imports {node.module}"


@pytest.mark.unit
@pytest.mark.boundary
def test_sdk_money_amount_has_no_arithmetic_and_rejects_floats() -> None:
    a = MoneyAmount(
        asset_id="knc:fixture:wwaa-poc",
        exponent=6,
        amount="400000000",
        amount_display="400.000000 KNC",
    )
    b = MoneyAmount(
        asset_id="knc:fixture:wwaa-poc",
        exponent=6,
        amount="100000000",
        amount_display="100.000000 KNC",
    )
    with pytest.raises(TypeError):
        _ = a + b  # type: ignore[operator]
    with pytest.raises(ValidationError):
        MoneyAmount(
            asset_id="knc:fixture:wwaa-poc",
            exponent=6,
            amount=400.5,  # type: ignore[arg-type]
            amount_display="400.500000 KNC",
        )


@pytest.mark.unit
@pytest.mark.boundary
def test_sdk_reason_code_includes_amendment5_codes() -> None:
    from wwaa_app_sdk import ReasonCode

    assert ReasonCode.OPERATION_ID_MISMATCH.value == "OPERATION_ID_MISMATCH"
    assert ReasonCode.APPROVAL_CONSUMED.value == "APPROVAL_CONSUMED"

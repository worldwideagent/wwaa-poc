"""Multi-owner SLH-DSA-SHAKE-128s keystore for the simulated cold device.

Honesty note (PLAN.md "Key custody", appendix D.1 and D.8, review U-14):
- Holding the 128s cold roots of multiple demo owners inside one software
  process is a stated PoC simplification; real deployments require independent
  offline hardware per owner.
- Secret keys are generated on first start into ``keys_dir`` with file mode
  ``0o600``, unencrypted at rest, and never returned over the socket or written
  anywhere else.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import KeyRole

from wwaa_services.isolated_signer.daemon.keystore import (
    StoredKey,
    atomic_write_file,
    compute_key_id,
)

_ID_RE = re.compile(ID_PATTERN)
STATE_FILENAME = "cold_state.json"


@dataclass
class ColdDeviceState:
    """Durable per-owner counters and single-use approval-code digest registry."""

    accepted_connections: int = 0
    op_connections: int = 0
    signed_count: int = 0
    refused_count: int = 0
    ops: dict[str, int] = field(default_factory=dict)
    signatures_by_owner: dict[str, int] = field(default_factory=dict)
    used_approval_code_digests: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted_connections": self.accepted_connections,
            "op_connections": self.op_connections,
            "signed_count": self.signed_count,
            "refused_count": self.refused_count,
            "ops": dict(self.ops),
            "signatures_by_owner": dict(self.signatures_by_owner),
            "used_approval_code_digests": list(self.used_approval_code_digests),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any], owners: Sequence[str]) -> ColdDeviceState:
        sig_by_owner: dict[str, int] = {owner: 0 for owner in owners}
        for owner, count in raw.get("signatures_by_owner", {}).items():
            if isinstance(owner, str) and type(count) is int and count >= 0:
                sig_by_owner[owner] = count
        ops: dict[str, int] = {}
        for name, count in raw.get("ops", {}).items():
            if isinstance(name, str) and type(count) is int and count >= 0:
                ops[name] = count
        used = [
            item
            for item in raw.get("used_approval_code_digests", [])
            if isinstance(item, str)
        ]
        return cls(
            accepted_connections=int(raw.get("accepted_connections", 0)),
            op_connections=int(raw.get("op_connections", 0)),
            signed_count=int(raw.get("signed_count", 0)),
            refused_count=int(raw.get("refused_count", 0)),
            ops=ops,
            signatures_by_owner=sig_by_owner,
            used_approval_code_digests=used,
        )


def _owner_filename(account_id: str) -> str:
    if _ID_RE.fullmatch(account_id) is None or "/" in account_id or ".." in account_id:
        raise ValueError(f"invalid owner account_id: {account_id!r}")
    return f"cold_{account_id}.key"


def _save_cold_key(path: Path, account_id: str, key: StoredKey) -> None:
    payload = {
        "account_id": account_id,
        "key_id": key.key_id,
        "public_key": key.public_key.hex(),
        "role": key.role.value,
        "secret_key": key.secret_key.hex(),
        "suite_id": key.suite_id,
    }
    atomic_write_file(path, dumps(payload), mode=0o600)


def _load_cold_key(path: Path, expected_account_id: str) -> StoredKey:
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise PermissionError(f"cold key file {path} has overly permissive mode {oct(mode)}")
    raw = loads_strict(path.read_bytes(), reject_noncanonical=True)
    if type(raw) is not dict:
        raise ValueError(f"corrupt cold key file {path}")
    if (
        raw.get("account_id") != expected_account_id
        or raw.get("role") != KeyRole.COLD_ROOT.value
        or raw.get("suite_id") != SUITE_SLH_DSA_128S
    ):
        raise ValueError(f"cold key file {path} metadata mismatch")
    pk = bytes.fromhex(raw["public_key"])
    sk = bytes.fromhex(raw["secret_key"])
    spec = SIG_SUITES[SUITE_SLH_DSA_128S]
    if len(pk) != spec.public_key_len or len(sk) != spec.secret_key_len:
        raise ValueError(f"cold key file {path} has invalid key lengths")
    computed_id = compute_key_id(SUITE_SLH_DSA_128S, pk)
    if raw.get("key_id") != computed_id:
        raise ValueError(f"cold key file {path} key_id mismatch")
    return StoredKey(
        role=KeyRole.COLD_ROOT,
        suite_id=SUITE_SLH_DSA_128S,
        key_id=computed_id,
        public_key=pk,
        secret_key=sk,
    )


class ColdKeyStore:
    """Manages per-owner 128s cold roots (0600 files) and durable signature counts."""

    def __init__(
        self,
        keys_dir: Path,
        owners: Sequence[str],
        *,
        pub_dir: Path | None = None,
    ) -> None:
        if not owners:
            raise ValueError("cold device requires at least one owner account_id")
        self.keys_dir = keys_dir
        self.pub_dir = pub_dir
        self.owners: tuple[str, ...] = tuple(dict.fromkeys(owners))
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.keys_dir, 0o700)

        self.keys: dict[str, StoredKey] = {}
        for owner in self.owners:
            key_path = self.keys_dir / _owner_filename(owner)
            if key_path.exists():
                self.keys[owner] = _load_cold_key(key_path, owner)
            else:
                kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
                key_id = compute_key_id(SUITE_SLH_DSA_128S, kp.public_key)
                stored = StoredKey(
                    role=KeyRole.COLD_ROOT,
                    suite_id=SUITE_SLH_DSA_128S,
                    key_id=key_id,
                    public_key=kp.public_key,
                    secret_key=kp.secret_key,
                )
                _save_cold_key(key_path, owner, stored)
                self.keys[owner] = stored

        self.state_path = self.keys_dir / STATE_FILENAME
        self.state = self._load_or_init_state()
        self._used_code_set: set[str] = set(self.state.used_approval_code_digests)
        self.export_public_keys()

    def _load_or_init_state(self) -> ColdDeviceState:
        if self.state_path.exists():
            mode = stat.S_IMODE(os.stat(self.state_path).st_mode)
            if mode & 0o077:
                raise PermissionError(
                    f"cold state file {self.state_path} has overly permissive mode {oct(mode)}"
                )
            raw = loads_strict(self.state_path.read_bytes(), reject_noncanonical=True)
            if type(raw) is not dict:
                raise ValueError(f"corrupt cold state file {self.state_path}")
            return ColdDeviceState.from_dict(raw, self.owners)
        state = ColdDeviceState(signatures_by_owner={owner: 0 for owner in self.owners})
        atomic_write_file(self.state_path, dumps(state.to_dict()), mode=0o600)
        return state

    def save_state(self) -> None:
        """Persist cold-device counters and used approval-code digests atomically."""
        atomic_write_file(self.state_path, dumps(self.state.to_dict()), mode=0o600)

    def get_owner_key(self, account_id: str) -> StoredKey | None:
        """Return the cold-root key for ``account_id`` or ``None`` if unknown."""
        return self.keys.get(account_id)

    def is_approval_code_used(self, code_digest: str) -> bool:
        """True if this per-approval code digest was already consumed."""
        return code_digest in self._used_code_set

    def mark_approval_code_used(self, code_digest: str) -> None:
        """Record a per-approval code digest as consumed."""
        if code_digest not in self._used_code_set:
            self._used_code_set.add(code_digest)
            self.state.used_approval_code_digests.append(code_digest)

    def export_public_keys(self) -> None:
        """Write public-only cold-root records to ``pub_dir`` when configured."""
        if self.pub_dir is None:
            return
        self.pub_dir.mkdir(parents=True, exist_ok=True)
        doc = {
            owner: {
                "key_id": key.key_id,
                "key": key.public_record(),
            }
            for owner, key in self.keys.items()
        }
        atomic_write_file(self.pub_dir / "cold_public_keys.json", dumps(doc), mode=0o644)


__all__ = ["STATE_FILENAME", "ColdDeviceState", "ColdKeyStore"]

"""Key generation, 0600 file persistence, and policy-epoch state for the isolated signer.

Honesty note (PLAN.md "Key custody", appendix D.8, review U-14):
- Secret keys are generated inside the signer process on first start and written
  exclusively to ``keys_dir`` with file mode ``0o600``.
- Keys are stored unencrypted at rest as canonical JSON files (PoC simplification;
  not HSM-backed or password-wrapped).
- No request path reads or returns secret-key bytes, and public-key exports (when
  ``pub_dir`` is configured) contain only public ``key`` records.
"""

from __future__ import annotations

import os
import secrets
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import (
    KEM_SUITES,
    SIG_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.secret import generate_kem_keypair, generate_sig_keypair
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import KeyRole

ROLE_SUITES: dict[KeyRole, str] = {
    KeyRole.DELEGATE: SUITE_SLH_DSA_128F,
    KeyRole.ADJUDICATOR: SUITE_SLH_DSA_128F,
    KeyRole.KEM: SUITE_FRODOKEM_640_SHAKE,
}

ROLE_FILENAMES: dict[KeyRole, str] = {
    KeyRole.DELEGATE: "delegate.key",
    KeyRole.ADJUDICATOR: "adjudicator.key",
    KeyRole.KEM: "kem.key",
}

PENDING_DELEGATE_FILENAME = "delegate_pending.key"
EARLIER_DELEGATE_FILENAME = "delegate_pending-{}.key"
STATE_FILENAME = "state.json"


def compute_key_id(suite_id: str, public_key: bytes) -> str:
    """Compute the frozen key id: ``digest_text(record_digest("key", key_record))``."""
    rec = validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": suite_id,
            "public_key": public_key.hex(),
        },
    )
    return digest_text(record_digest("key", rec))


def make_key_record(suite_id: str, public_key: bytes) -> dict[str, Any]:
    """Build a validated public ``key`` record."""
    return validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": suite_id,
            "public_key": public_key.hex(),
        },
    )


def atomic_write_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write ``data`` atomically via a temp sibling created with ``mode`` and fsynced."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


@dataclass(frozen=True, slots=True)
class StoredKey:
    """One loaded keypair; ``__repr__`` redacts secret bytes."""

    role: KeyRole
    suite_id: str
    key_id: str
    public_key: bytes
    secret_key: bytes

    def __repr__(self) -> str:
        return (
            f"StoredKey(role={self.role.value!r}, suite_id={self.suite_id!r}, "
            f"key_id={self.key_id!r}, public_key_len={len(self.public_key)}, "
            "secret_key=<redacted>)"
        )

    def public_record(self) -> dict[str, Any]:
        """Return the validated public ``key`` record without any secret material."""
        return make_key_record(self.suite_id, self.public_key)


@dataclass
class SignerCounters:
    """Mutable request and connection counters persisted alongside signer state."""

    accepted_connections: int = 0
    op_connections: int = 0
    signed_count: int = 0
    decapsulated_count: int = 0
    refused_count: int = 0
    indeterminate_count: int = 0
    ops: dict[str, int] = field(default_factory=dict)
    sockets: dict[str, int] = field(
        default_factory=lambda: {"delegate": 0, "adjudicator": 0, "kem": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted_connections": self.accepted_connections,
            "op_connections": self.op_connections,
            "signed_count": self.signed_count,
            "decapsulated_count": self.decapsulated_count,
            "refused_count": self.refused_count,
            "indeterminate_count": self.indeterminate_count,
            "ops": dict(self.ops),
            "sockets": dict(self.sockets),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SignerCounters:
        sockets = {"delegate": 0, "adjudicator": 0, "kem": 0}
        for name, val in raw.get("sockets", {}).items():
            if name in sockets and type(val) is int and val >= 0:
                sockets[name] = val
        ops: dict[str, int] = {}
        for name, val in raw.get("ops", {}).items():
            if isinstance(name, str) and type(val) is int and val >= 0:
                ops[name] = val
        return cls(
            accepted_connections=int(raw.get("accepted_connections", 0)),
            op_connections=int(raw.get("op_connections", 0)),
            signed_count=int(raw.get("signed_count", 0)),
            decapsulated_count=int(raw.get("decapsulated_count", 0)),
            refused_count=int(raw.get("refused_count", 0)),
            indeterminate_count=int(raw.get("indeterminate_count", 0)),
            ops=ops,
            sockets=sockets,
        )


@dataclass
class SignerState:
    """Durable state for policy epoch enforcement, cold-root pin, and counters."""

    policy_epoch: int = 1
    pinned_cold_root: dict[str, Any] | None = None
    pinned_cold_root_key_id: str | None = None
    pinned_account_id: str | None = None
    pinned_ledger_issuer: str | None = None
    pinned_delegate_bindings: dict[str, str] = field(default_factory=dict)
    active_policy_root: str | None = None
    last_policy_update_digest: str | None = None
    pending_delegate_key_id: str | None = None
    counters: SignerCounters = field(default_factory=SignerCounters)

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_epoch": self.policy_epoch,
            "pinned_cold_root": self.pinned_cold_root,
            "pinned_cold_root_key_id": self.pinned_cold_root_key_id,
            "pinned_account_id": self.pinned_account_id,
            "pinned_ledger_issuer": self.pinned_ledger_issuer,
            "pinned_delegate_bindings": dict(self.pinned_delegate_bindings),
            "active_policy_root": self.active_policy_root,
            "last_policy_update_digest": self.last_policy_update_digest,
            "pending_delegate_key_id": self.pending_delegate_key_id,
            "counters": self.counters.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SignerState:
        epoch = raw.get("policy_epoch")
        if type(epoch) is not int or epoch < 1:
            raise ValueError(f"invalid persisted policy_epoch: {epoch!r}")
        cold_root = raw.get("pinned_cold_root")
        cold_key_id: str | None = None
        if cold_root is not None:
            cold_root, cold_key_id = _validate_cold_root_record(cold_root)
            stored_kid = raw.get("pinned_cold_root_key_id")
            if stored_kid is not None and stored_kid != cold_key_id:
                raise ValueError("persisted pinned_cold_root_key_id does not match key record")
        raw_bindings = raw.get("pinned_delegate_bindings", {})
        if type(raw_bindings) is not dict:
            raise ValueError("corrupt persisted pinned_delegate_bindings")
        bindings: dict[str, str] = {}
        for label, kid in raw_bindings.items():
            if not isinstance(label, str) or not isinstance(kid, str):
                raise ValueError("corrupt persisted pinned_delegate_bindings entry")
            bindings[label] = kid
        raw_counters = raw.get("counters", {})
        if type(raw_counters) is not dict:
            raise ValueError("corrupt persisted counters")
        pinned_acct = raw.get("pinned_account_id")
        if pinned_acct is not None and not isinstance(pinned_acct, str):
            raise ValueError("corrupt persisted pinned_account_id")
        pinned_issuer = raw.get("pinned_ledger_issuer")
        if pinned_issuer is not None and not isinstance(pinned_issuer, str):
            raise ValueError("corrupt persisted pinned_ledger_issuer")
        return cls(
            policy_epoch=epoch,
            pinned_cold_root=cold_root,
            pinned_cold_root_key_id=cold_key_id,
            pinned_account_id=pinned_acct,
            pinned_ledger_issuer=pinned_issuer,
            pinned_delegate_bindings=bindings,
            active_policy_root=raw.get("active_policy_root"),
            last_policy_update_digest=raw.get("last_policy_update_digest"),
            pending_delegate_key_id=raw.get("pending_delegate_key_id"),
            counters=SignerCounters.from_dict(raw_counters),
        )


def _validate_cold_root_record(cold_root: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    validated = validate("key", dict(cold_root))
    if validated["suite_id"] != SUITE_SLH_DSA_128S:
        raise ValueError(
            f"cold root pin requires {SUITE_SLH_DSA_128S}, got {validated['suite_id']!r}"
        )
    pk_bytes = bytes.fromhex(validated["public_key"])
    expected_len = SIG_SUITES[SUITE_SLH_DSA_128S].public_key_len
    if len(pk_bytes) != expected_len:
        raise ValueError(
            f"cold root public key must be {expected_len} bytes, got {len(pk_bytes)}"
        )
    return validated, digest_text(record_digest("key", validated))


def _expected_lengths(suite_id: str) -> tuple[int, int]:
    if suite_id in SIG_SUITES:
        spec = SIG_SUITES[suite_id]
        return spec.public_key_len, spec.secret_key_len
    if suite_id in KEM_SUITES:
        spec = KEM_SUITES[suite_id]
        return spec.public_key_len, spec.secret_key_len
    raise ValueError(f"unsupported suite {suite_id!r}")


def _save_key(path: Path, key: StoredKey) -> None:
    payload = {
        "key_id": key.key_id,
        "public_key": key.public_key.hex(),
        "role": key.role.value,
        "secret_key": key.secret_key.hex(),
        "suite_id": key.suite_id,
    }
    atomic_write_file(path, dumps(payload), mode=0o600)


def _load_key(path: Path, expected_role: KeyRole, expected_suite: str) -> StoredKey:
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise PermissionError(f"key file {path} has overly permissive mode {oct(mode)}; expected 0600")
    raw = loads_strict(path.read_bytes(), reject_noncanonical=True)
    if type(raw) is not dict:
        raise ValueError(f"corrupt key file {path}")
    if raw.get("role") != expected_role.value or raw.get("suite_id") != expected_suite:
        raise ValueError(f"key file {path} role/suite mismatch")
    pk = bytes.fromhex(raw["public_key"])
    sk = bytes.fromhex(raw["secret_key"])
    pk_len, sk_len = _expected_lengths(expected_suite)
    if len(pk) != pk_len or len(sk) != sk_len:
        raise ValueError(f"key file {path} has invalid key byte lengths")
    computed_id = compute_key_id(expected_suite, pk)
    if raw.get("key_id") != computed_id:
        raise ValueError(f"key file {path} key_id does not match public_key")
    return StoredKey(
        role=expected_role,
        suite_id=expected_suite,
        key_id=computed_id,
        public_key=pk,
        secret_key=sk,
    )


def _generate_role_key(role: KeyRole) -> StoredKey:
    suite_id = ROLE_SUITES[role]
    if role is KeyRole.KEM:
        kp = generate_kem_keypair(suite_id)
    else:
        kp = generate_sig_keypair(suite_id)
    key_id = compute_key_id(suite_id, kp.public_key)
    return StoredKey(
        role=role,
        suite_id=suite_id,
        key_id=key_id,
        public_key=kp.public_key,
        secret_key=kp.secret_key,
    )


class SignerKeyStore:
    """Manages persistent keys (0600), rotation staging, public exports, and epoch state."""

    def __init__(
        self,
        keys_dir: Path,
        *,
        pub_dir: Path | None = None,
        initial_epoch: int = 1,
        pinned_cold_root: dict[str, Any] | None = None,
    ) -> None:
        self.keys_dir = keys_dir
        self.pub_dir = pub_dir
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.keys_dir, 0o700)

        self.keys: dict[KeyRole, StoredKey] = {}
        self.pending_delegate: StoredKey | None = None

        for role, filename in ROLE_FILENAMES.items():
            key_path = self.keys_dir / filename
            if key_path.exists():
                self.keys[role] = _load_key(key_path, role, ROLE_SUITES[role])
            else:
                key = _generate_role_key(role)
                _save_key(key_path, key)
                self.keys[role] = key

        pending_path = self.keys_dir / PENDING_DELEGATE_FILENAME
        if pending_path.exists():
            self.pending_delegate = _load_key(
                pending_path, KeyRole.DELEGATE, ROLE_SUITES[KeyRole.DELEGATE]
            )

        self.earlier_delegates = [
            _load_key(path, KeyRole.DELEGATE, ROLE_SUITES[KeyRole.DELEGATE])
            for path in sorted(self.keys_dir.glob(EARLIER_DELEGATE_FILENAME.format("*")))
        ]

        self.state_path = self.keys_dir / STATE_FILENAME
        self.state = self._load_or_init_state(initial_epoch, pinned_cold_root)
        self.export_public_keys()

    def _load_or_init_state(
        self,
        initial_epoch: int,
        pinned_cold_root: dict[str, Any] | None,
    ) -> SignerState:
        if self.state_path.exists():
            mode = stat.S_IMODE(os.stat(self.state_path).st_mode)
            if mode & 0o077:
                raise PermissionError(
                    f"state file {self.state_path} has overly permissive mode {oct(mode)}"
                )
            raw = loads_strict(self.state_path.read_bytes(), reject_noncanonical=True)
            if type(raw) is not dict:
                raise ValueError(f"corrupt state file {self.state_path}")
            state = SignerState.from_dict(raw)
            if pinned_cold_root is not None:
                validated, kid = _validate_cold_root_record(pinned_cold_root)
                if state.pinned_cold_root_key_id is None:
                    state.pinned_cold_root = validated
                    state.pinned_cold_root_key_id = kid
                    self._save_state(state)
                elif state.pinned_cold_root_key_id != kid:
                    raise ValueError(
                        "configured pinned cold root conflicts with persisted cold root pin"
                    )
            return state

        cold_rec: dict[str, Any] | None = None
        cold_kid: str | None = None
        if pinned_cold_root is not None:
            cold_rec, cold_kid = _validate_cold_root_record(pinned_cold_root)
        state = SignerState(
            policy_epoch=max(1, int(initial_epoch)),
            pinned_cold_root=cold_rec,
            pinned_cold_root_key_id=cold_kid,
            pending_delegate_key_id=(
                self.pending_delegate.key_id if self.pending_delegate is not None else None
            ),
        )
        self._save_state(state)
        return state

    def _save_state(self, state: SignerState) -> None:
        atomic_write_file(self.state_path, dumps(state.to_dict()), mode=0o600)

    def save_state(self) -> None:
        """Persist the current epoch, pin, and counter state atomically."""
        self._save_state(self.state)

    def pin_cold_root(
        self,
        cold_root_record: Mapping[str, Any],
        *,
        account_id: str | None = None,
        ledger_issuer: str | None = None,
        delegate_bindings: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Validate and atomically persist the account's cold-root pin and genesis anchors.

        Once persisted, the cold-root pin is immutable: re-pinning the same key
        only backfills unset genesis metadata (``account_id``, ``ledger_issuer``,
        ``delegate_bindings``), and attempting to pin a different key raises
        ``ValueError``.
        """
        validated, kid = _validate_cold_root_record(cold_root_record)
        changed = False
        if self.state.pinned_cold_root_key_id is not None:
            if self.state.pinned_cold_root_key_id != kid:
                raise ValueError("cannot replace an already-persisted cold root pin")
            assert self.state.pinned_cold_root is not None
        else:
            self.state.pinned_cold_root = validated
            self.state.pinned_cold_root_key_id = kid
            changed = True

        if account_id is not None and self.state.pinned_account_id is None:
            self.state.pinned_account_id = account_id
            changed = True
        if ledger_issuer is not None and self.state.pinned_ledger_issuer is None:
            self.state.pinned_ledger_issuer = ledger_issuer
            changed = True
        if delegate_bindings and not self.state.pinned_delegate_bindings:
            self.state.pinned_delegate_bindings = dict(delegate_bindings)
            changed = True

        if changed:
            self.save_state()
        return dict(self.state.pinned_cold_root), kid

    def get_key(self, role: KeyRole) -> StoredKey:
        """Return the active key for ``role``."""
        return self.keys[role]

    def prepare_rotation(self) -> StoredKey:
        """Generate and durably stage a new 128f delegate key without activating it.

        A key that was staged before remains. The owner may have signed an update that names it,
        and the ledger can still finalize that update. Without the key nobody could then act for
        the account.
        """
        if self.pending_delegate is not None:
            earlier = self.pending_delegate
            _save_key(self.keys_dir / EARLIER_DELEGATE_FILENAME.format(earlier.key_id[-16:]), earlier)
            self.earlier_delegates.append(earlier)
        new_key = _generate_role_key(KeyRole.DELEGATE)
        _save_key(self.keys_dir / PENDING_DELEGATE_FILENAME, new_key)
        self.pending_delegate = new_key
        self.state.pending_delegate_key_id = new_key.key_id
        self.save_state()
        return new_key

    def advance_policy(
        self,
        *,
        policy_epoch: int,
        update_digest: str,
        active_policy_root: str | None = None,
        activate_key_id: str | None = None,
    ) -> StoredKey:
        """Enter a new policy epoch and return the delegate key that is active in it.

        With ``activate_key_id`` that staged key takes the place of the old one. The epoch is
        saved after the key and before the staged files are erased. So after a crash the same
        update can be applied once more, or the epoch shows that it already was.
        """
        promoted = None if activate_key_id is None else self.staged_delegates()[activate_key_id]
        if promoted is not None:
            _save_key(self.keys_dir / ROLE_FILENAMES[KeyRole.DELEGATE], promoted)
            self.keys[KeyRole.DELEGATE] = promoted
            self.pending_delegate, self.earlier_delegates = None, []
            self.state.pending_delegate_key_id = None
        self.state.policy_epoch = policy_epoch
        self.state.last_policy_update_digest = update_digest
        if active_policy_root is not None:
            self.state.active_policy_root = active_policy_root
        self.save_state()
        if promoted is not None:
            # No update of the epoch before can be finalized any more, so no other staged key is needed.
            for path in self.keys_dir.glob(EARLIER_DELEGATE_FILENAME.format("*")):
                path.unlink(missing_ok=True)
            (self.keys_dir / PENDING_DELEGATE_FILENAME).unlink(missing_ok=True)
            self.export_public_keys()
        return self.keys[KeyRole.DELEGATE]

    def staged_delegates(self) -> dict[str, StoredKey]:
        """Return every prepared delegate key that is not active yet, by key id."""
        newest = [] if self.pending_delegate is None else [self.pending_delegate]
        return {key.key_id: key for key in [*self.earlier_delegates, *newest]}

    def export_public_keys(self) -> None:
        """Write public-only key records to ``pub_dir`` when configured."""
        if self.pub_dir is None:
            return
        self.pub_dir.mkdir(parents=True, exist_ok=True)
        doc = {
            role.value.lower(): {
                "key_id": key.key_id,
                "key": key.public_record(),
            }
            for role, key in self.keys.items()
        }
        atomic_write_file(self.pub_dir / "public_keys.json", dumps(doc), mode=0o644)


__all__ = [
    "EARLIER_DELEGATE_FILENAME",
    "PENDING_DELEGATE_FILENAME",
    "ROLE_FILENAMES",
    "ROLE_SUITES",
    "STATE_FILENAME",
    "SignerCounters",
    "SignerKeyStore",
    "SignerState",
    "StoredKey",
    "atomic_write_file",
    "compute_key_id",
    "make_key_record",
]

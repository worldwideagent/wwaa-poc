"""Validator signing key custody (0600 files) and public-record export.

RESTRICTED MODULE: this is the ONLY module in ``ledger_node`` that imports
``wwaa_core.crypto_pq.secret``. The keyless sequencer never imports this module.

On first start:
- Always generates a real ``slh-dsa-shake-128s`` signing keypair into
  ``keys_dir/validator_128s.key.json`` (mode ``0600``).
- When the labelled ``test-128f`` profile is enabled by configuration, also
  generates a real ``slh-dsa-shake-128f`` signing keypair into
  ``keys_dir/validator_128f.key.json`` (mode ``0600``).
- Exports ONLY the public record for the active signing profile into
  ``pub_dir/validator_public_key.json`` using
  ``wwaa_services.bootstrap.pub_reader.write_validator_public_record``.

Honesty note:
- Keys are stored unencrypted at rest on the validator's private keys volume
  (mode 0600, uid 10003). No hardware security module is simulated.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, format_hex, loads_strict, parse_hex
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile

from wwaa_services.bootstrap.pub_reader import write_validator_public_record

_KEY_FILE_128S = "validator_128s.key.json"
_KEY_FILE_128F = "validator_128f.key.json"
_KEY_FILE_SCHEMA = "wwaa-poc/validator.secret_key/1"


def _atomic_write_secret(path: Path, data: bytes) -> None:
    """Atomically write secret key JSON with strict ``0600`` permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _load_or_generate_keypair(
    path: Path,
    suite_id: str,
    *,
    allow_generate: bool,
) -> tuple[KeyPair, dict[str, Any], str]:
    """Load an existing 0600 keypair from ``path`` or generate on first start only.

    Refuses loose file permissions (any group/other bits set) instead of
    silently repairing them, and refuses to silently mint a new identity when
    ``allow_generate`` is False (Ruling 12, findings 23 and 24).
    """
    spec = SIG_SUITES[suite_id]
    if path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
        if (mode & 0o077) != 0:
            raise PermissionError(
                f"validator secret key file {path} has mode {oct(mode)}; expected 0600 (no group/other access)"
            )
        raw = path.read_bytes()
        doc = loads_strict(raw, reject_noncanonical=True)
        if not isinstance(doc, dict) or doc.get("schema") != _KEY_FILE_SCHEMA:
            raise ValueError(f"invalid validator secret key file: {path}")
        if doc.get("suite_id") != suite_id:
            raise ValueError(f"suite mismatch in {path}: expected {suite_id}")
        pk = parse_hex(str(doc["public_key"]))
        sk = parse_hex(str(doc["secret_key"]))
        if len(pk) != spec.public_key_len or len(sk) != spec.secret_key_len:
            raise ValueError(f"key length mismatch in {path}")
        kp = KeyPair(public_key=pk, secret_key=sk)
    else:
        if not allow_generate:
            raise FileNotFoundError(
                f"validator secret key {path} is missing while a public record or genesis "
                "already pins an identity; refusing to silently mint a new key"
            )
        kp = generate_sig_keypair(suite_id)
        doc = {
            "schema": _KEY_FILE_SCHEMA,
            "suite_id": suite_id,
            "public_key": format_hex(kp.public_key),
            "secret_key": format_hex(kp.secret_key),
        }
        _atomic_write_secret(path, dumps(doc))

    key_record = validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": suite_id,
            "public_key": format_hex(kp.public_key),
        },
    )
    key_id = digest_text(record_digest("key", key_record))
    return kp, key_record, key_id


@dataclass(frozen=True, slots=True)
class LoadedValidatorKey:
    """In-memory handle for one validator signing keypair."""

    suite_id: str
    key_id: str
    key_record: dict[str, Any]
    _secret_key: bytes

    def sign(self, suite_id: str, message: bytes) -> bytes:
        """Sign canonical ``signed.context`` bytes with this key."""
        if suite_id != self.suite_id:
            raise ValueError(f"key suite {self.suite_id!r} cannot sign for {suite_id!r}")
        return pq_sign(suite_id, self._secret_key, message)


class ValidatorKeystore:
    """Manages one validator's 128s key (and optional 128f test key) plus public export."""

    def __init__(
        self,
        *,
        validator_id: str,
        keys_dir: Path,
        pub_dir: Path,
        signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
        genesis_path: Path | None = None,
    ) -> None:
        self.validator_id = validator_id
        self.keys_dir = Path(keys_dir)
        self.pub_dir = Path(pub_dir)
        self.signing_profile = SigningProfile.parse(signing_profile)

        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.pub_dir.mkdir(parents=True, exist_ok=True)

        # Refuse silent key re-minting once a public record or genesis already exists.
        identity_pinned = (self.pub_dir / "validator_public_key.json").exists() or (
            genesis_path is not None and Path(genesis_path).exists()
        )
        allow_generate = not identity_pinned

        # Always ensure a real 128s signing key exists on disk (mode 0600).
        kp_s, rec_s, kid_s = _load_or_generate_keypair(
            self.keys_dir / _KEY_FILE_128S,
            SUITE_SLH_DSA_128S,
            allow_generate=allow_generate,
        )
        self._key_128s = LoadedValidatorKey(
            suite_id=SUITE_SLH_DSA_128S,
            key_id=kid_s,
            key_record=rec_s,
            _secret_key=kp_s.secret_key,
        )

        self._key_128f: LoadedValidatorKey | None = None
        if self.signing_profile is SigningProfile.TEST_128F:
            kp_f, rec_f, kid_f = _load_or_generate_keypair(
                self.keys_dir / _KEY_FILE_128F,
                SUITE_SLH_DSA_128F,
                allow_generate=allow_generate,
            )
            self._key_128f = LoadedValidatorKey(
                suite_id=SUITE_SLH_DSA_128F,
                key_id=kid_f,
                key_record=rec_f,
                _secret_key=kp_f.secret_key,
            )

        # Export ONLY the public record for the active profile to pub_dir.
        self.public_record_path: Path = write_validator_public_record(
            self.pub_dir,
            self.validator_id,
            self.active_key.key_record,
        )

    @property
    def active_key(self) -> LoadedValidatorKey:
        """Return the signing key for the configured signing profile."""
        if self.signing_profile is SigningProfile.TEST_128F:
            assert self._key_128f is not None
            return self._key_128f
        return self._key_128s

    @property
    def key_id(self) -> str:
        """Return the active validator ``key_id``."""
        return self.active_key.key_id

    @property
    def key_record(self) -> dict[str, Any]:
        """Return a copy of the active validator public ``key`` record."""
        return dict(self.active_key.key_record)

    def sign_fn(self, suite_id: str, canonical_ctx_bytes: bytes) -> bytes:
        """Callback matching ``wwaa_ledger.quorum.SignFn``."""
        return self.active_key.sign(suite_id, canonical_ctx_bytes)


__all__ = [
    "LoadedValidatorKey",
    "ValidatorKeystore",
]

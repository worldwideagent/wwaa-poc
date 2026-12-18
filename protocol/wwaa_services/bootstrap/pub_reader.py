"""Strict public-record reader and validator for key-holder public volumes.

Honesty note:
- Per-holder key generation with public-only hand-off volumes (``/pub/<holder>``)
  follows PLAN.md "Key custody" and Ruling 5 (inspired by the public draft's
  separation of signing processes from networked processes, pp. 330, 366).
- This module never holds a secret key and never imports
  ``wwaa_core.crypto_pq.secret``.
- Every public directory is strictly inspected: unexpected files, symlinks,
  unexpected fields, secret-looking field names or markers, wrong key byte
  lengths (including secret-key byte lengths), non-canonical JSON, and
  mismatched key ids are refused with an error naming the offending file.
- Because the ledger service is built in a separate package after BOOT, this
  module also defines and exports the canonical validator public-record format
  (``validator_public_key.json``, schema ``wwaa-poc/validator.public_record/1``)
  and optional auxiliary actor public-record format (``actor_public_keys.json``).
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_hex
from wwaa_core.crypto_pq import (
    KEM_SUITES,
    SIG_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.dst import digest_text
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignPurpose

with contextlib.redirect_stdout(sys.stderr):
    from wwaa_ledger.quorum import SigningProfile  # noqa: E402

from wwaa_services.bootstrap._pending_contract import (
    ACTOR_PUBLIC_FILENAME,
    COLD_ACCEPTANCES_FILENAME,
    COLD_ACCEPTANCES_SCHEMA,
    COLD_PUBLIC_FILENAME,
    SIGNER_PUBLIC_FILENAME,
    VALIDATOR_PUBLIC_FILENAME,
    VALIDATOR_PUBLIC_SCHEMA,
)

_ID_RE = re.compile(ID_PATTERN)
_MAX_PUB_BYTES: int = 256 * 1024

_SECRET_FIELD_SUBSTRINGS: tuple[str, ...] = (
    "secret",
    "private",
    "mnemonic",
    "passphrase",
    "password",
    "seed_bytes",
    "shared_secret",
)
_SECRET_FIELD_EXACT: frozenset[str] = frozenset({"sk", "priv", "privkey", "secret_key", "private_key"})
_SECRET_VALUE_MARKERS: tuple[str, ...] = (
    "stand-in-secret",
    "-----BEGIN",
)

_SIGNER_REQUIRED_ROLES: frozenset[str] = frozenset({"delegate", "adjudicator", "kem"})
_SIGNER_ROLE_SUITES: Mapping[str, str] = MappingProxyType(
    {
        "delegate": SUITE_SLH_DSA_128F,
        "adjudicator": SUITE_SLH_DSA_128F,
        "kem": SUITE_FRODOKEM_640_SHAKE,
    }
)


class PublicRecordError(ValueError):
    """Raised when a public-key directory or file fails strict validation.

    ``path`` names the offending file or directory.
    """

    def __init__(self, path: Path | str, message: str) -> None:
        self.path = Path(path)
        super().__init__(f"{self.path}: {message}")


@dataclass(frozen=True, slots=True)
class PublicKeyRecord:
    """One validated public key entry (never contains secret bytes)."""

    key_id: str
    suite_id: str
    public_key_hex: str
    key: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh mutable dict matching the signer export entry shape."""
        return {
            "key_id": self.key_id,
            "key": dict(self.key),
        }


@dataclass(frozen=True, slots=True)
class SignerPublicRecord:
    """Validated public keys exported by one isolated signer daemon."""

    holder_id: str
    delegate: PublicKeyRecord
    adjudicator: PublicKeyRecord
    kem: PublicKeyRecord


@dataclass(frozen=True, slots=True)
class ColdAcceptanceSignature:
    """One cold-root-signed height-zero royalty acceptance exported by the cold device."""

    acceptance_id: str
    account_id: str
    acceptance_digest: str
    signature: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ColdDevicePublicRecord:
    """Validated 128s cold-root public keys and optional signed acceptances from the cold device."""

    holder_id: str
    owners: Mapping[str, PublicKeyRecord]
    acceptances: Mapping[str, ColdAcceptanceSignature] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class ValidatorPublicRecord:
    """Validated block-signing public key exported by one validator."""

    validator_id: str
    key: PublicKeyRecord


@dataclass(frozen=True, slots=True)
class ActorPublicRecord:
    """Validated public keys exported by an optional auxiliary key holder."""

    holder_id: str
    keys: Mapping[str, PublicKeyRecord]


@dataclass(frozen=True, slots=True)
class PublicKeyBundle:
    """All validated public records collected from key-holder public volumes."""

    signers: Mapping[str, SignerPublicRecord]
    cold_device: ColdDevicePublicRecord
    validators: Mapping[str, ValidatorPublicRecord]
    actors: Mapping[str, ActorPublicRecord]


def _scan_for_secret_indicators(value: Any, path: Path, field_path: str = "$") -> None:
    """Reject any field name or string marker that resembles secret material."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PublicRecordError(path, f"{field_path}: non-string JSON key")
            lowered = key.lower()
            if lowered in _SECRET_FIELD_EXACT or any(
                token in lowered for token in _SECRET_FIELD_SUBSTRINGS
            ):
                raise PublicRecordError(
                    path, f"secret-like field {key!r} at {field_path} is forbidden in public records"
                )
            _scan_for_secret_indicators(item, path, f"{field_path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_for_secret_indicators(item, path, f"{field_path}[{idx}]")
    elif isinstance(value, str):
        for marker in _SECRET_VALUE_MARKERS:
            if marker in value:
                raise PublicRecordError(
                    path, f"secret-like marker {marker!r} detected at {field_path}"
                )


def _check_directory_clean(
    pub_dir: Path,
    expected_filename: str,
    *,
    optional_filenames: frozenset[str] = frozenset(),
) -> Path:
    """Ensure ``pub_dir`` exists, is not a symlink, and contains only allowed files."""
    if pub_dir.is_symlink():
        raise PublicRecordError(pub_dir, "public directory must not be a symlink")
    if not pub_dir.is_dir():
        raise PublicRecordError(pub_dir, "public directory does not exist")
    allowed = frozenset({expected_filename}) | optional_filenames
    entries = sorted(pub_dir.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.name not in allowed:
            raise PublicRecordError(
                entry,
                f"unexpected file in public directory (expected only {sorted(allowed)!r})",
            )
    target = pub_dir / expected_filename
    if target.is_symlink():
        raise PublicRecordError(target, "public record file must not be a symlink")
    if not target.is_file():
        raise PublicRecordError(target, f"missing required public record file {expected_filename!r}")
    for opt_name in sorted(optional_filenames):
        opt_path = pub_dir / opt_name
        if opt_path.is_symlink():
            raise PublicRecordError(opt_path, "public record file must not be a symlink")
        if opt_path.exists() and not opt_path.is_file():
            raise PublicRecordError(opt_path, f"optional public record {opt_name!r} must be a regular file")
    return target


def _load_canonical_json_object(file_path: Path) -> dict[str, Any]:
    """Read and strictly parse a canonical JSON object file, rejecting secrets and oversize."""
    try:
        st = file_path.lstat()
    except OSError as exc:
        raise PublicRecordError(file_path, f"cannot stat public record: {exc}") from exc
    if st.st_size == 0:
        raise PublicRecordError(file_path, "public record file is empty")
    if st.st_size > _MAX_PUB_BYTES:
        raise PublicRecordError(
            file_path, f"public record exceeds {_MAX_PUB_BYTES} bytes ({st.st_size} bytes)"
        )
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise PublicRecordError(file_path, f"cannot read public record: {exc}") from exc
    for marker in _SECRET_VALUE_MARKERS:
        if marker.encode("ascii") in raw:
            raise PublicRecordError(file_path, f"secret-like marker {marker!r} detected in file")
    try:
        parsed = loads_strict(raw, reject_noncanonical=True, max_bytes=_MAX_PUB_BYTES)
    except CanonicalError as exc:
        raise PublicRecordError(file_path, f"invalid or non-canonical JSON: {exc}") from exc
    if type(parsed) is not dict:
        raise PublicRecordError(file_path, "public record must be a JSON object")
    _scan_for_secret_indicators(parsed, file_path)
    return parsed


def _expected_key_lengths(suite_id: str) -> tuple[int, int]:
    """Return ``(public_key_len, secret_key_len)`` for a frozen suite id."""
    if suite_id in SIG_SUITES:
        spec = SIG_SUITES[suite_id]
        return spec.public_key_len, spec.secret_key_len
    if suite_id in KEM_SUITES:
        spec = KEM_SUITES[suite_id]
        return spec.public_key_len, spec.secret_key_len
    raise ValueError(f"unsupported suite_id {suite_id!r}")


def _validate_public_key_entry(
    raw_entry: Any,
    *,
    file_path: Path,
    field_label: str,
    allowed_suites: frozenset[str],
) -> PublicKeyRecord:
    """Validate ``{key_id, key}`` with exact public-key byte length and secret-length refusal."""
    if not isinstance(raw_entry, Mapping):
        raise PublicRecordError(file_path, f"{field_label}: expected an object")
    expected_keys = frozenset({"key_id", "key"})
    keys = set(raw_entry)
    unknown = sorted(keys - expected_keys)
    if unknown:
        raise PublicRecordError(
            file_path, f"{field_label}: unexpected fields: {', '.join(unknown)}"
        )
    missing = sorted(expected_keys - keys)
    if missing:
        raise PublicRecordError(
            file_path, f"{field_label}: missing fields: {', '.join(missing)}"
        )

    raw_key = raw_entry["key"]
    if not isinstance(raw_key, Mapping):
        raise PublicRecordError(file_path, f"{field_label}.key: expected an object")
    key_fields = frozenset({"schema", "suite_id", "public_key"})
    unknown_kf = sorted(set(raw_key) - key_fields)
    if unknown_kf:
        raise PublicRecordError(
            file_path, f"{field_label}.key: unexpected fields: {', '.join(unknown_kf)}"
        )
    missing_kf = sorted(key_fields - set(raw_key))
    if missing_kf:
        raise PublicRecordError(
            file_path, f"{field_label}.key: missing fields: {', '.join(missing_kf)}"
        )

    # Check suite and exact byte length BEFORE generic wire validation so we can
    # specifically report secret-key lengths (e.g., 64B SLH-DSA or 19888B FrodoKEM).
    suite_id = raw_key["suite_id"]
    if not isinstance(suite_id, str) or suite_id not in allowed_suites:
        raise PublicRecordError(
            file_path,
            f"{field_label}.key.suite_id: expected one of {sorted(allowed_suites)}, got {suite_id!r}",
        )
    pk_hex = raw_key["public_key"]
    if not isinstance(pk_hex, str):
        raise PublicRecordError(file_path, f"{field_label}.key.public_key: expected hex string")
    try:
        pk_bytes = parse_hex(pk_hex)
    except CanonicalError as exc:
        raise PublicRecordError(file_path, f"{field_label}.key.public_key: {exc}") from exc

    pk_len, sk_len = _expected_key_lengths(suite_id)
    if len(pk_bytes) == sk_len or len(pk_bytes) == pk_len + sk_len:
        raise PublicRecordError(
            file_path,
            f"{field_label}.key.public_key: secret-key length detected "
            f"({len(pk_bytes)} bytes for {suite_id}; expected {pk_len}-byte public key)",
        )
    if len(pk_bytes) != pk_len:
        raise PublicRecordError(
            file_path,
            f"{field_label}.key.public_key: wrong length {len(pk_bytes)} bytes for {suite_id} "
            f"(expected {pk_len} bytes)",
        )

    try:
        validated_key = validate("key", dict(raw_key))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise PublicRecordError(file_path, f"{field_label}.key: {exc}") from exc

    computed_id = digest_text(record_digest("key", validated_key))
    declared_id = raw_entry["key_id"]
    if not isinstance(declared_id, str) or declared_id != computed_id:
        raise PublicRecordError(
            file_path,
            f"{field_label}.key_id: mismatch (declared {declared_id!r}, computed {computed_id!r})",
        )

    return PublicKeyRecord(
        key_id=computed_id,
        suite_id=suite_id,
        public_key_hex=validated_key["public_key"],
        key=MappingProxyType(validated_key),
    )


def read_signer_public_record(pub_dir: Path | str, *, holder_id: str | None = None) -> SignerPublicRecord:
    """Read and strictly validate an isolated signer's ``public_keys.json``."""
    directory = Path(pub_dir)
    resolved_holder = holder_id or directory.name
    file_path = _check_directory_clean(directory, SIGNER_PUBLIC_FILENAME)
    doc = _load_canonical_json_object(file_path)

    keys = set(doc)
    unknown = sorted(keys - _SIGNER_REQUIRED_ROLES)
    if unknown:
        raise PublicRecordError(file_path, f"unexpected role entries: {', '.join(unknown)}")
    missing = sorted(_SIGNER_REQUIRED_ROLES - keys)
    if missing:
        raise PublicRecordError(file_path, f"missing required role entries: {', '.join(missing)}")

    parsed: dict[str, PublicKeyRecord] = {}
    for role_name in ("delegate", "adjudicator", "kem"):
        parsed[role_name] = _validate_public_key_entry(
            doc[role_name],
            file_path=file_path,
            field_label=role_name,
            allowed_suites=frozenset({_SIGNER_ROLE_SUITES[role_name]}),
        )

    key_ids = [parsed["delegate"].key_id, parsed["adjudicator"].key_id, parsed["kem"].key_id]
    if len(set(key_ids)) != 3:
        raise PublicRecordError(file_path, "signer roles must have distinct key_ids")

    return SignerPublicRecord(
        holder_id=resolved_holder,
        delegate=parsed["delegate"],
        adjudicator=parsed["adjudicator"],
        kem=parsed["kem"],
    )


def format_cold_acceptances_record(
    acceptances: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Build a canonical cold-device genesis-acceptances export dict (``wwaa-poc/cold.acceptances/1``)."""
    out_entries: dict[str, Any] = {}
    for acc_id in sorted(acceptances):
        if not isinstance(acc_id, str) or _ID_RE.fullmatch(acc_id) is None:
            raise ValueError(f"invalid acceptance_id {acc_id!r}")
        raw = acceptances[acc_id]
        if not isinstance(raw, Mapping):
            raise ValueError(f"acceptance {acc_id!r}: expected mapping")
        expected = frozenset({"acceptance_id", "account_id", "acceptance_digest", "signature"})
        if set(raw) != expected:
            raise ValueError(
                f"acceptance {acc_id!r}: fields must be exactly {sorted(expected)}"
            )
        if raw["acceptance_id"] != acc_id:
            raise ValueError(f"acceptance {acc_id!r}: acceptance_id must match map key")
        acct_id = raw["account_id"]
        if not isinstance(acct_id, str) or _ID_RE.fullmatch(acct_id) is None:
            raise ValueError(f"acceptance {acc_id!r}: invalid account_id {acct_id!r}")
        validated_sig = validate("signature.block", dict(raw["signature"]))
        if validated_sig["alg"] != SUITE_SLH_DSA_128S:
            raise ValueError(
                f"acceptance {acc_id!r}: cold acceptance signature must use {SUITE_SLH_DSA_128S!r}"
            )
        out_entries[acc_id] = {
            "acceptance_id": acc_id,
            "account_id": acct_id,
            "acceptance_digest": raw["acceptance_digest"],
            "signature": validated_sig,
        }
    return {
        "schema": COLD_ACCEPTANCES_SCHEMA,
        "acceptances": out_entries,
    }


def write_cold_acceptances_record(
    pub_dir: Path | str,
    acceptances: Mapping[str, Mapping[str, Any]],
) -> Path:
    """Atomically write ``cold_acceptances.json`` into ``pub_dir`` (mode 0644)."""
    doc = format_cold_acceptances_record(acceptances)
    dest = Path(pub_dir) / COLD_ACCEPTANCES_FILENAME
    _atomic_write_public(dest, dumps(doc))
    return dest


def read_cold_acceptances_record(
    file_path: Path | str,
    *,
    known_owners: Mapping[str, PublicKeyRecord] | None = None,
) -> Mapping[str, ColdAcceptanceSignature]:
    """Read and strictly validate ``cold_acceptances.json``."""
    target = Path(file_path)
    if target.is_symlink():
        raise PublicRecordError(target, "cold acceptances file must not be a symlink")
    doc = _load_canonical_json_object(target)
    expected_top = frozenset({"schema", "acceptances"})
    unknown_top = sorted(set(doc) - expected_top)
    if unknown_top:
        raise PublicRecordError(target, f"unexpected fields: {', '.join(unknown_top)}")
    missing_top = sorted(expected_top - set(doc))
    if missing_top:
        raise PublicRecordError(target, f"missing required fields: {', '.join(missing_top)}")
    if doc["schema"] != COLD_ACCEPTANCES_SCHEMA:
        raise PublicRecordError(
            target,
            f"schema mismatch: expected {COLD_ACCEPTANCES_SCHEMA!r}, got {doc['schema']!r}",
        )
    raw_map = doc["acceptances"]
    if not isinstance(raw_map, Mapping):
        raise PublicRecordError(target, "acceptances: expected a JSON object")

    parsed: dict[str, ColdAcceptanceSignature] = {}
    expected_entry = frozenset({"acceptance_id", "account_id", "acceptance_digest", "signature"})
    for acc_id in sorted(raw_map):
        if _ID_RE.fullmatch(acc_id) is None:
            raise PublicRecordError(target, f"invalid acceptance_id {acc_id!r}")
        entry = raw_map[acc_id]
        if not isinstance(entry, Mapping):
            raise PublicRecordError(target, f"acceptances.{acc_id}: expected an object")
        unknown_e = sorted(set(entry) - expected_entry)
        if unknown_e:
            raise PublicRecordError(
                target, f"acceptances.{acc_id}: unexpected fields: {', '.join(unknown_e)}"
            )
        missing_e = sorted(expected_entry - set(entry))
        if missing_e:
            raise PublicRecordError(
                target, f"acceptances.{acc_id}: missing fields: {', '.join(missing_e)}"
            )
        if entry["acceptance_id"] != acc_id:
            raise PublicRecordError(
                target, f"acceptances.{acc_id}.acceptance_id must match map key"
            )
        acct_id = entry["account_id"]
        if not isinstance(acct_id, str) or _ID_RE.fullmatch(acct_id) is None:
            raise PublicRecordError(target, f"acceptances.{acc_id}: invalid account_id {acct_id!r}")
        acc_digest = entry["acceptance_digest"]
        if not isinstance(acc_digest, str) or not acc_digest.startswith("s512:"):
            raise PublicRecordError(target, f"acceptances.{acc_id}: invalid acceptance_digest")
        try:
            sig_block = validate("signature.block", dict(entry["signature"]))
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise PublicRecordError(target, f"acceptances.{acc_id}.signature: {exc}") from exc
        sig_ctx = sig_block["ctx"]
        if (
            sig_block["alg"] != SUITE_SLH_DSA_128S
            or sig_ctx["suite_id"] != SUITE_SLH_DSA_128S
            or sig_ctx["purpose"] != SignPurpose.APPROVAL.value
            or sig_ctx["account_id"] != acct_id
            or sig_ctx["authority_id"] != acct_id
            or sig_ctx["payload_digest"] != acc_digest
        ):
            raise PublicRecordError(
                target,
                f"acceptances.{acc_id}.signature: cold-root signature context mismatch",
            )
        if known_owners is not None:
            owner_key = known_owners.get(acct_id)
            if owner_key is None or sig_block["key_id"] != owner_key.key_id:
                raise PublicRecordError(
                    target,
                    f"acceptances.{acc_id}.signature: key_id does not match enrolled cold root for {acct_id!r}",
                )
        parsed[acc_id] = ColdAcceptanceSignature(
            acceptance_id=acc_id,
            account_id=acct_id,
            acceptance_digest=acc_digest,
            signature=MappingProxyType(sig_block),
        )
    return MappingProxyType(parsed)


def read_cold_device_public_record(
    pub_dir: Path | str, *, holder_id: str | None = None
) -> ColdDevicePublicRecord:
    """Read and strictly validate the cold device's ``cold_public_keys.json`` and optional ``cold_acceptances.json``."""
    directory = Path(pub_dir)
    resolved_holder = holder_id or directory.name
    file_path = _check_directory_clean(
        directory,
        COLD_PUBLIC_FILENAME,
        optional_filenames=frozenset({COLD_ACCEPTANCES_FILENAME}),
    )
    doc = _load_canonical_json_object(file_path)
    if not doc:
        raise PublicRecordError(file_path, "cold device public record contains no accounts")

    owners: dict[str, PublicKeyRecord] = {}
    seen_kids: set[str] = set()
    for owner_id in sorted(doc):
        if _ID_RE.fullmatch(owner_id) is None:
            raise PublicRecordError(file_path, f"invalid account identifier {owner_id!r}")
        rec = _validate_public_key_entry(
            doc[owner_id],
            file_path=file_path,
            field_label=owner_id,
            allowed_suites=frozenset({SUITE_SLH_DSA_128S}),
        )
        if rec.key_id in seen_kids:
            raise PublicRecordError(file_path, f"duplicate cold-root key_id for {owner_id!r}")
        seen_kids.add(rec.key_id)
        owners[owner_id] = rec

    owners_view = MappingProxyType(owners)
    acceptances: Mapping[str, ColdAcceptanceSignature] = MappingProxyType({})
    acc_file = directory / COLD_ACCEPTANCES_FILENAME
    if acc_file.exists():
        acceptances = read_cold_acceptances_record(acc_file, known_owners=owners_view)

    return ColdDevicePublicRecord(
        holder_id=resolved_holder,
        owners=owners_view,
        acceptances=acceptances,
    )


def format_validator_public_record(
    validator_id: str,
    key_record: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a canonical validator public-record dict (for validator services to export).

    Schema ``wwaa-poc/validator.public_record/1``, written to
    ``<pub_dir>/validator_public_key.json`` in RFC 8785 canonical JSON.
    """
    if not isinstance(validator_id, str) or _ID_RE.fullmatch(validator_id) is None:
        raise ValueError(f"invalid validator_id {validator_id!r}")
    validated_key = validate("key", dict(key_record))
    suite_id = validated_key["suite_id"]
    if suite_id not in SIG_SUITES:
        raise ValueError(f"validator key must use a signature suite, got {suite_id!r}")
    pk_bytes = parse_hex(validated_key["public_key"])
    spec = SIG_SUITES[suite_id]
    if len(pk_bytes) != spec.public_key_len:
        raise ValueError(
            f"validator public key length mismatch for {suite_id}: "
            f"got {len(pk_bytes)}, expected {spec.public_key_len}"
        )
    key_id = digest_text(record_digest("key", validated_key))
    return {
        "schema": VALIDATOR_PUBLIC_SCHEMA,
        "validator_id": validator_id,
        "key_id": key_id,
        "key": validated_key,
    }


def _atomic_write_public(path: Path, data: bytes) -> None:
    """Write canonical public-record bytes atomically with mode 0644."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def write_validator_public_record(
    pub_dir: Path | str,
    validator_id: str,
    key_record: Mapping[str, Any],
) -> Path:
    """Atomically write ``validator_public_key.json`` into ``pub_dir`` (mode 0644)."""
    doc = format_validator_public_record(validator_id, key_record)
    dest = Path(pub_dir) / VALIDATOR_PUBLIC_FILENAME
    _atomic_write_public(dest, dumps(doc))
    return dest


def read_validator_public_record(
    pub_dir: Path | str,
    *,
    expected_validator_id: str | None = None,
    signing_profile: SigningProfile | str = SigningProfile.PRODUCTION_128S,
) -> ValidatorPublicRecord:
    """Read and strictly validate a validator's ``validator_public_key.json``."""
    profile = SigningProfile.parse(signing_profile)
    directory = Path(pub_dir)
    file_path = _check_directory_clean(directory, VALIDATOR_PUBLIC_FILENAME)
    doc = _load_canonical_json_object(file_path)

    expected_fields = frozenset({"schema", "validator_id", "key_id", "key"})
    keys = set(doc)
    unknown = sorted(keys - expected_fields)
    if unknown:
        raise PublicRecordError(file_path, f"unexpected fields: {', '.join(unknown)}")
    missing = sorted(expected_fields - keys)
    if missing:
        raise PublicRecordError(file_path, f"missing required fields: {', '.join(missing)}")

    if doc["schema"] != VALIDATOR_PUBLIC_SCHEMA:
        raise PublicRecordError(
            file_path, f"schema mismatch: expected {VALIDATOR_PUBLIC_SCHEMA!r}, got {doc['schema']!r}"
        )
    validator_id = doc["validator_id"]
    if not isinstance(validator_id, str) or _ID_RE.fullmatch(validator_id) is None:
        raise PublicRecordError(file_path, f"invalid validator_id {validator_id!r}")
    if expected_validator_id is not None and validator_id != expected_validator_id:
        raise PublicRecordError(
            file_path,
            f"validator_id mismatch: expected {expected_validator_id!r}, got {validator_id!r}",
        )

    key_rec = _validate_public_key_entry(
        {"key_id": doc["key_id"], "key": doc["key"]},
        file_path=file_path,
        field_label=validator_id,
        allowed_suites=frozenset({profile.suite_id}),
    )
    return ValidatorPublicRecord(validator_id=validator_id, key=key_rec)


def format_actor_public_records(
    keys_by_name: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Build a canonical auxiliary-actor public-record mapping (for harness holders)."""
    if not keys_by_name:
        raise ValueError("actor public records require at least one key")
    out: dict[str, Any] = {}
    for name in sorted(keys_by_name):
        if not isinstance(name, str) or _ID_RE.fullmatch(name) is None:
            raise ValueError(f"invalid actor key name {name!r}")
        validated_key = validate("key", dict(keys_by_name[name]))
        suite_id = validated_key["suite_id"]
        pk_len, _sk_len = _expected_key_lengths(suite_id)
        pk_bytes = parse_hex(validated_key["public_key"])
        if len(pk_bytes) != pk_len:
            raise ValueError(
                f"actor public key {name!r} length mismatch: got {len(pk_bytes)}, expected {pk_len}"
            )
        out[name] = {
            "key_id": digest_text(record_digest("key", validated_key)),
            "key": validated_key,
        }
    return out


def write_actor_public_records(
    pub_dir: Path | str,
    keys_by_name: Mapping[str, Mapping[str, Any]],
) -> Path:
    """Atomically write ``actor_public_keys.json`` into ``pub_dir`` (mode 0644)."""
    doc = format_actor_public_records(keys_by_name)
    dest = Path(pub_dir) / ACTOR_PUBLIC_FILENAME
    _atomic_write_public(dest, dumps(doc))
    return dest


def read_actor_public_record(
    pub_dir: Path | str, *, holder_id: str | None = None
) -> ActorPublicRecord:
    """Read and strictly validate an optional auxiliary holder's ``actor_public_keys.json``."""
    directory = Path(pub_dir)
    resolved_holder = holder_id or directory.name
    file_path = _check_directory_clean(directory, ACTOR_PUBLIC_FILENAME)
    doc = _load_canonical_json_object(file_path)
    if not doc:
        raise PublicRecordError(file_path, "actor public record contains no keys")

    allowed_suites = frozenset(SIG_SUITES) | frozenset(KEM_SUITES)
    parsed: dict[str, PublicKeyRecord] = {}
    seen_kids: set[str] = set()
    for name in sorted(doc):
        if _ID_RE.fullmatch(name) is None:
            raise PublicRecordError(file_path, f"invalid key name {name!r}")
        rec = _validate_public_key_entry(
            doc[name],
            file_path=file_path,
            field_label=name,
            allowed_suites=allowed_suites,
        )
        if rec.key_id in seen_kids:
            raise PublicRecordError(file_path, f"duplicate key_id for actor key {name!r}")
        seen_kids.add(rec.key_id)
        parsed[name] = rec

    return ActorPublicRecord(holder_id=resolved_holder, keys=MappingProxyType(parsed))


def _classify_pub_dir(
    pub_dir: Path,
    *,
    expected_signers: frozenset[str],
    expected_validators: frozenset[str],
    expected_actors: frozenset[str],
    cold_holder_id: str,
) -> str:
    """Identify holder kind by directory name, refusing unknown holders."""
    name = pub_dir.name
    if name == cold_holder_id:
        return "cold"
    if name in expected_signers:
        return "signer"
    if name in expected_validators:
        return "validator"
    if name in expected_actors:
        return "actor"
    raise PublicRecordError(pub_dir, f"unrecognized public-key holder directory {name!r}")


def read_public_directories(
    pub_dirs: Sequence[Path | str],
    *,
    expected_signers: Sequence[str],
    expected_validators: Sequence[str],
    expected_actors: Sequence[str] = (),
    optional_actors: Sequence[str] = (),
    cold_holder_id: str = "cold-device",
    signing_profile: SigningProfile | str = SigningProfile.PRODUCTION_128S,
) -> PublicKeyBundle:
    """Read, validate, and cross-check every mounted public-key directory.

    Enforces:
    - All required signers, validators, and the cold device are present.
    - No duplicate holder directories.
    - No secret-looking files, fields, or key lengths.
    - Global uniqueness of every public ``key_id`` across all holders.
    """
    profile = SigningProfile.parse(signing_profile)
    signer_set = frozenset(expected_signers)
    validator_set = frozenset(expected_validators)
    actor_set = frozenset(expected_actors) | frozenset(optional_actors)
    optional_actor_set = frozenset(optional_actors)

    signers: dict[str, SignerPublicRecord] = {}
    validators: dict[str, ValidatorPublicRecord] = {}
    actors: dict[str, ActorPublicRecord] = {}
    cold_rec: ColdDevicePublicRecord | None = None
    seen_holders: set[str] = set()

    for raw_dir in pub_dirs:
        directory = Path(raw_dir)
        holder = directory.name
        if holder in seen_holders:
            raise PublicRecordError(directory, f"duplicate public directory for holder {holder!r}")
        seen_holders.add(holder)

        kind = _classify_pub_dir(
            directory,
            expected_signers=signer_set,
            expected_validators=validator_set,
            expected_actors=actor_set,
            cold_holder_id=cold_holder_id,
        )
        if kind == "cold":
            cold_rec = read_cold_device_public_record(directory, holder_id=holder)
        elif kind == "signer":
            signers[holder] = read_signer_public_record(directory, holder_id=holder)
        elif kind == "validator":
            validators[holder] = read_validator_public_record(
                directory,
                expected_validator_id=holder,
                signing_profile=profile,
            )
        elif kind == "actor":
            if holder in optional_actor_set and (
                not directory.exists() or not any(directory.iterdir())
            ):
                continue
            actors[holder] = read_actor_public_record(directory, holder_id=holder)

    if cold_rec is None:
        raise PublicRecordError(
            Path(cold_holder_id), f"missing required cold-device public directory {cold_holder_id!r}"
        )
    missing_signers = sorted(signer_set - set(signers))
    if missing_signers:
        raise PublicRecordError(
            Path(missing_signers[0]),
            f"missing required signer public directories: {', '.join(missing_signers)}",
        )
    missing_vals = sorted(validator_set - set(validators))
    if missing_vals:
        raise PublicRecordError(
            Path(missing_vals[0]),
            f"missing required validator public directories: {', '.join(missing_vals)}",
        )
    required_actors = frozenset(expected_actors) - optional_actor_set
    missing_actors = sorted(required_actors - set(actors))
    if missing_actors:
        raise PublicRecordError(
            Path(missing_actors[0]),
            f"missing required actor public directories: {', '.join(missing_actors)}",
        )

    # Verify global key_id uniqueness across every holder so no two holders share a key.
    seen_global: dict[str, str] = {}

    def _register_kid(kid: str, owner_desc: str, source_path: Path) -> None:
        prev = seen_global.get(kid)
        if prev is not None:
            raise PublicRecordError(
                source_path,
                f"duplicate key_id {kid} shared between {prev} and {owner_desc}",
            )
        seen_global[kid] = owner_desc

    for owner_id, rec in sorted(cold_rec.owners.items()):
        _register_kid(rec.key_id, f"cold:{owner_id}", Path(cold_holder_id) / COLD_PUBLIC_FILENAME)
    for sid, srec in sorted(signers.items()):
        for role_name, rec in (
            ("delegate", srec.delegate),
            ("adjudicator", srec.adjudicator),
            ("kem", srec.kem),
        ):
            _register_kid(rec.key_id, f"{sid}:{role_name}", Path(sid) / SIGNER_PUBLIC_FILENAME)
    for vid, vrec in sorted(validators.items()):
        _register_kid(vrec.key.key_id, f"validator:{vid}", Path(vid) / VALIDATOR_PUBLIC_FILENAME)
    for aid, arec in sorted(actors.items()):
        for kname, rec in sorted(arec.keys.items()):
            _register_kid(rec.key_id, f"{aid}:{kname}", Path(aid) / ACTOR_PUBLIC_FILENAME)

    return PublicKeyBundle(
        signers=MappingProxyType(dict(sorted(signers.items()))),
        cold_device=cold_rec,
        validators=MappingProxyType(dict(sorted(validators.items()))),
        actors=MappingProxyType(dict(sorted(actors.items()))),
    )


__all__ = [
    "ACTOR_PUBLIC_FILENAME",
    "COLD_ACCEPTANCES_FILENAME",
    "COLD_ACCEPTANCES_SCHEMA",
    "COLD_PUBLIC_FILENAME",
    "SIGNER_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_FILENAME",
    "VALIDATOR_PUBLIC_SCHEMA",
    "ActorPublicRecord",
    "ColdAcceptanceSignature",
    "ColdDevicePublicRecord",
    "PublicKeyBundle",
    "PublicKeyRecord",
    "PublicRecordError",
    "SignerPublicRecord",
    "ValidatorPublicRecord",
    "format_actor_public_records",
    "format_cold_acceptances_record",
    "format_validator_public_record",
    "read_actor_public_record",
    "read_cold_acceptances_record",
    "read_cold_device_public_record",
    "read_public_directories",
    "read_signer_public_record",
    "read_validator_public_record",
    "write_actor_public_records",
    "write_cold_acceptances_record",
    "write_validator_public_record",
]

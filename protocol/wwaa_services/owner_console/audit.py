"""Append-only hash-chained local outcome log for the owner console.

Every approval, decline, or refused attempt is written as one canonical JSONL
line under ``data_dir/owner_console_outcomes.jsonl`` with zero secret material
(no raw approval codes, no CSRF tokens, no session cookies, no signature bytes
or keys). Each entry links to the previous line's SHAKE256-512 digest so local
tampering is detectable.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, loads_strict
from wwaa_core.dst import digest, digest_text

CONSOLE_AUDIT_TAG = "wwaa-poc/v1/owner_console.audit"


class OutcomeLogError(ValueError):
    """Raised when the append-only console outcome log is corrupt."""


@dataclass(frozen=True, slots=True)
class OutcomeEntry:
    """One verified outcome entry from the console's append-only log."""

    seq: int
    approval_request_digest: str
    kind: str
    account_id: str
    node_id: str
    outcome: str
    canonical_payload_digest: str | None
    signed_record_type: str | None
    cold_root_key_id: str | None
    signature_len: int | None
    cold_audit_seq: int | None
    cold_owner_sig_count: int | None
    reason_code: str | None
    logical_epoch: str | None
    prev_digest: str | None
    entry_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dict view suitable for templates and inspection."""
        return {
            "seq": self.seq,
            "approval_request_digest": self.approval_request_digest,
            "kind": self.kind,
            "account_id": self.account_id,
            "node_id": self.node_id,
            "outcome": self.outcome,
            "canonical_payload_digest": self.canonical_payload_digest,
            "signed_record_type": self.signed_record_type,
            "cold_root_key_id": self.cold_root_key_id,
            "signature_len": self.signature_len,
            "cold_audit_seq": self.cold_audit_seq,
            "cold_owner_sig_count": self.cold_owner_sig_count,
            "reason_code": self.reason_code,
            "logical_epoch": self.logical_epoch,
            "prev_digest": self.prev_digest,
            "entry_digest": self.entry_digest,
        }


def _compute_entry_digest(body: dict[str, Any]) -> str:
    return digest_text(digest(CONSOLE_AUDIT_TAG, dumps(body)))


class OutcomeAuditLog:
    """Append-only hash-chained JSONL log of owner-console decisions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._last_digest: str | None = None
        self._resolved: dict[str, OutcomeEntry] = {}
        self._entries: list[OutcomeEntry] = []
        if self.path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        raw_lines = self.path.read_bytes().splitlines()
        prev: str | None = None
        for idx, line in enumerate(raw_lines, start=1):
            if not line:
                continue
            try:
                record = loads_strict(line, reject_noncanonical=True)
            except CanonicalError as exc:
                raise OutcomeLogError(f"non-canonical audit line {idx}: {exc}") from exc
            if not isinstance(record, dict):
                raise OutcomeLogError(f"audit line {idx} must be a JSON object")
            if record.get("seq") != idx:
                raise OutcomeLogError(f"audit line {idx} has seq={record.get('seq')}")
            if record.get("prev_digest") != prev:
                raise OutcomeLogError(f"audit line {idx} prev_digest mismatch")
            declared_digest = record.get("entry_digest")
            body = {k: v for k, v in record.items() if k != "entry_digest"}
            expected_digest = _compute_entry_digest(body)
            if declared_digest != expected_digest:
                raise OutcomeLogError(f"audit line {idx} entry_digest mismatch")
            entry = self._entry_from_record(record)
            self._entries.append(entry)
            if entry.outcome in {"APPROVED", "REJECTED"}:
                self._resolved[entry.approval_request_digest] = entry
            self._seq = idx
            prev = expected_digest
        self._last_digest = prev

    @staticmethod
    def _entry_from_record(record: dict[str, Any]) -> OutcomeEntry:
        return OutcomeEntry(
            seq=int(record["seq"]),
            approval_request_digest=str(record["approval_request_digest"]),
            kind=str(record["kind"]),
            account_id=str(record["account_id"]),
            node_id=str(record["node_id"]),
            outcome=str(record["outcome"]),
            canonical_payload_digest=record.get("canonical_payload_digest"),
            signed_record_type=record.get("signed_record_type"),
            cold_root_key_id=record.get("cold_root_key_id"),
            signature_len=record.get("signature_len"),
            cold_audit_seq=record.get("cold_audit_seq"),
            cold_owner_sig_count=record.get("cold_owner_sig_count"),
            reason_code=record.get("reason_code"),
            logical_epoch=record.get("logical_epoch"),
            prev_digest=record.get("prev_digest"),
            entry_digest=str(record["entry_digest"]),
        )

    @property
    def seq(self) -> int:
        """Current highest audit sequence number (0 when empty)."""
        with self._lock:
            return self._seq

    def resolved_entry(self, approval_request_digest: str) -> OutcomeEntry | None:
        """Return the terminal ``APPROVED`` or ``REJECTED`` entry for a digest, if any."""
        with self._lock:
            return self._resolved.get(approval_request_digest)

    def recent_entries(self, *, account_id: str | None = None, limit: int = 25) -> list[OutcomeEntry]:
        """Return most recent entries, optionally filtered by owner ``account_id``."""
        with self._lock:
            filtered = (
                [e for e in self._entries if e.account_id == account_id]
                if account_id is not None
                else list(self._entries)
            )
            return list(reversed(filtered[-limit:]))

    def append(
        self,
        *,
        approval_request_digest: str,
        kind: str,
        account_id: str,
        node_id: str,
        outcome: str,
        canonical_payload_digest: str | None = None,
        signed_record_type: str | None = None,
        cold_root_key_id: str | None = None,
        signature_len: int | None = None,
        cold_audit_seq: int | None = None,
        cold_owner_sig_count: int | None = None,
        reason_code: str | None = None,
        logical_epoch: str | None = None,
    ) -> OutcomeEntry:
        """Append one hash-chained outcome entry and fsync it to disk."""
        with self._lock:
            return self._append_unlocked(
                approval_request_digest=approval_request_digest,
                kind=kind,
                account_id=account_id,
                node_id=node_id,
                outcome=outcome,
                canonical_payload_digest=canonical_payload_digest,
                signed_record_type=signed_record_type,
                cold_root_key_id=cold_root_key_id,
                signature_len=signature_len,
                cold_audit_seq=cold_audit_seq,
                cold_owner_sig_count=cold_owner_sig_count,
                reason_code=reason_code,
                logical_epoch=logical_epoch,
            )

    def _append_unlocked(
        self,
        *,
        approval_request_digest: str,
        kind: str,
        account_id: str,
        node_id: str,
        outcome: str,
        canonical_payload_digest: str | None = None,
        signed_record_type: str | None = None,
        cold_root_key_id: str | None = None,
        signature_len: int | None = None,
        cold_audit_seq: int | None = None,
        cold_owner_sig_count: int | None = None,
        reason_code: str | None = None,
        logical_epoch: str | None = None,
    ) -> OutcomeEntry:
        next_seq = self._seq + 1
        body: dict[str, Any] = {
            "seq": next_seq,
            "approval_request_digest": approval_request_digest,
            "kind": kind,
            "account_id": account_id,
            "node_id": node_id,
            "outcome": outcome,
            "canonical_payload_digest": canonical_payload_digest,
            "signed_record_type": signed_record_type,
            "cold_root_key_id": cold_root_key_id,
            "signature_len": signature_len,
            "cold_audit_seq": cold_audit_seq,
            "cold_owner_sig_count": cold_owner_sig_count,
            "reason_code": reason_code,
            "logical_epoch": logical_epoch,
            "prev_digest": self._last_digest,
        }
        entry_digest = _compute_entry_digest(body)
        full_record = {**body, "entry_digest": entry_digest}
        encoded = dumps(full_record) + b"\n"

        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

        entry = self._entry_from_record(full_record)
        self._seq = next_seq
        self._last_digest = entry_digest
        self._entries.append(entry)
        if outcome in {"APPROVED", "REJECTED"}:
            self._resolved[approval_request_digest] = entry
        return entry


def verify_outcome_log(path: Path) -> list[OutcomeEntry]:
    """Re-verify every hash-chain link in ``path`` and return all entries."""
    log = OutcomeAuditLog(path)
    return list(log._entries)


__all__ = [
    "CONSOLE_AUDIT_TAG",
    "OutcomeAuditLog",
    "OutcomeEntry",
    "OutcomeLogError",
    "verify_outcome_log",
]

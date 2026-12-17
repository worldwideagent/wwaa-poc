"""Append-only hash-chained JSONL audit log for signer daemons.

Every accepted connection (including peer-uid refusals, malformed frames,
signing operations, decapsulations, and stats queries) appends one canonical
JSON line to the audit log. Each line commits to the previous line's digest
under the domain tag ``wwaa-poc/v1/signer.audit`` (PoC extension of appendix D.3).

Secret key material, shared secrets, and raw approval codes are never written
to the audit log.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text

AUDIT_DOMAIN_TAG = "wwaa-poc/v1/signer.audit"


class AuditLog:
    """Hash-chained append-only JSONL audit writer with restart recovery."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.seq: int = 0
        self.prev_digest: str | None = None
        self._load_existing()

    def _load_existing(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            return
        raw_lines = self.path.read_bytes().splitlines()
        last_seq = 0
        last_digest: str | None = None
        for idx, line in enumerate(raw_lines, 1):
            if not line:
                continue
            entry = loads_strict(line, reject_noncanonical=True)
            if type(entry) is not dict:
                raise ValueError(f"corrupt audit log line {idx}")
            entry_seq = entry.get("seq")
            if entry_seq != idx:
                raise ValueError(f"non-sequential audit entry at line {idx}: {entry_seq!r}")
            if entry.get("prev_digest") != last_digest:
                raise ValueError(f"broken audit hash chain at line {idx}")
            claimed = entry.get("entry_digest")
            body = {k: v for k, v in entry.items() if k != "entry_digest"}
            expected = digest_text(digest(AUDIT_DOMAIN_TAG, dumps(body)))
            if claimed != expected:
                raise ValueError(f"audit entry digest mismatch at line {idx}")
            last_seq = idx
            last_digest = expected
        self.seq = last_seq
        self.prev_digest = last_digest

    def append(
        self,
        *,
        socket_name: str,
        peer_uid: int | None,
        req_id: str,
        op: str,
        account_id: str | None,
        key_id: str | None,
        purpose: str | None,
        payload_digest: str | None,
        result: str,
        code: str | None,
        policy_epoch: str | None = None,
        approval_code_digest: str | None = None,
        action_intent_digest: str | None = None,
        mandate_digest: str | None = None,
    ) -> dict[str, Any]:
        """Append one hash-chained audit entry and flush it to disk."""
        next_seq = self.seq + 1
        body: dict[str, Any] = {
            "seq": next_seq,
            "socket": socket_name,
            "peer_uid": peer_uid,
            "req_id": req_id,
            "op": op,
            "account_id": account_id,
            "key_id": key_id,
            "purpose": purpose,
            "payload_digest": payload_digest,
            "result": result,
            "code": code,
            "policy_epoch": policy_epoch,
            "approval_code_digest": approval_code_digest,
            "action_intent_digest": action_intent_digest,
            "mandate_digest": mandate_digest,
            "prev_digest": self.prev_digest,
        }
        entry_digest = digest_text(digest(AUDIT_DOMAIN_TAG, dumps(body)))
        entry = dict(body)
        entry["entry_digest"] = entry_digest
        line = dumps(entry) + b"\n"

        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            os.chmod(self.path, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)

        self.seq = next_seq
        self.prev_digest = entry_digest
        return entry


def verify_audit_log(path: Path) -> list[dict[str, Any]]:
    """Read and verify every entry and hash link in an audit log file."""
    entries: list[dict[str, Any]] = []
    if not path.exists():
        return entries
    last_digest: str | None = None
    for idx, line in enumerate(path.read_bytes().splitlines(), 1):
        entry = loads_strict(line, reject_noncanonical=True)
        if type(entry) is not dict:
            raise ValueError(f"audit line {idx} is not an object")
        if entry.get("seq") != idx:
            raise ValueError(f"audit line {idx} has unexpected seq {entry.get('seq')!r}")
        if entry.get("prev_digest") != last_digest:
            raise ValueError(f"audit line {idx} has mismatched prev_digest")
        claimed = entry.get("entry_digest")
        body = {k: v for k, v in entry.items() if k != "entry_digest"}
        expected = digest_text(digest(AUDIT_DOMAIN_TAG, dumps(body)))
        if claimed != expected:
            raise ValueError(f"audit line {idx} has invalid entry_digest")
        last_digest = expected
        entries.append(entry)
    return entries


__all__ = ["AUDIT_DOMAIN_TAG", "AuditLog", "verify_audit_log"]

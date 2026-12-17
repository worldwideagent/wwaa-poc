"""Load public checkpoint-verification anchors without any secret-key import."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wwaa_core.dst import DigestError, parse_digest_text
from wwaa_core.types import SchemaError, validate
from wwaa_ledger.quorum import key_id_for


@dataclass(frozen=True, slots=True)
class VerificationAnchors:
    """Genesis-pinned public validator set, key records, and execution domain."""

    validator_set: dict[str, Any]
    key_records: dict[str, dict[str, Any]]
    execution_domain_digest: str

    def __post_init__(self) -> None:
        validated_set = validate("validator_set", self.validator_set)
        parse_digest_text(self.execution_domain_digest)
        records: dict[str, dict[str, Any]] = {}
        for claimed_id, record in self.key_records.items():
            validated = validate("key", record)
            derived_id = key_id_for(validated)
            if claimed_id != derived_id:
                raise ValueError("validator key id does not match its public record")
            records[claimed_id] = validated
        if set(records) != set(validated_set["key_ids"]):
            raise ValueError("validator set and public key directory differ")
        object.__setattr__(self, "validator_set", validated_set)
        object.__setattr__(self, "key_records", records)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> VerificationAnchors:
        """Validate the public anchor fields used by chain bundles and genesis."""
        try:
            key_records = value["key_records"]
            validator_set = value["validator_set"]
            domain = value["execution_domain_digest"]
        except KeyError as exc:
            raise ValueError(f"public genesis anchor is missing {exc.args[0]}") from exc
        if not isinstance(key_records, dict) or not isinstance(validator_set, dict):
            raise ValueError("public genesis validator anchors must be objects")
        if not isinstance(domain, str):
            raise ValueError("execution domain digest must be text")
        return cls(
            validator_set=validator_set,
            key_records=key_records,
            execution_domain_digest=domain,
        )

    @classmethod
    def load(cls, path: str | Path) -> VerificationAnchors:
        """Read and validate a public JSON genesis file; never read key files."""
        try:
            value = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("public genesis anchors are unavailable") from exc
        if not isinstance(value, dict):
            raise ValueError("public genesis anchors must be a JSON object")
        try:
            return cls.from_dict(value)
        except (SchemaError, DigestError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid public genesis anchors: {exc}") from exc

"""JSON Schema and registry mirrors for the frozen records.

Run ``python -m wwaa_core.types.export``. The only stdout is one JSON object,
``{"registry": {...}, "wire": {...}}``. ``tools/gen_schemas.py`` re-serialises each
document with ``serialize`` so the files do not depend on dict order.

Python validation is the authority. Exported schemas are weaker for opaque
bodies and for an envelope payload: those are plain objects in JSON Schema.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.dst import DOMAIN_TAGS, TAGS
from wwaa_core.errors import (
    API_ERROR_STATUS,
    ApiErrorCode,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.types.ledger import LEDGER_OPS
from wwaa_core.types.model import REGISTRY, json_schema
from wwaa_core.types.signing import (
    NOT_PRODUCED,
    SIGNING_USE_NOTE,
    KeyRole,
    SignerOp,
    SignerResult,
    SignPurpose,
)


def serialize(document: Any) -> bytes:
    """Byte-stable JSON. ``tools/gen_schemas.py`` must use the same shape."""
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def wire_documents() -> dict[str, Any]:
    """One JSON Schema per registered record, keyed by ``<type>.schema.json``."""
    return {type_id + ".schema.json": json_schema(type_id) for type_id in sorted(REGISTRY)}


def registry_documents() -> dict[str, Any]:
    """JSON mirrors of the closed sets. Enum order is the Python declaration order."""
    return {
        "actions.v1.json": [kind.value for kind in ActionKind],
        "api_errors.v1.json": [
            {"code": code.value, "status": API_ERROR_STATUS[code]} for code in ApiErrorCode
        ],
        "decisions.v1.json": [item.value for item in Decision],
        "key_roles.v1.json": [item.value for item in KeyRole],
        "ledger_ops.v1.json": list(LEDGER_OPS),
        "reason_codes.v1.json": [code.value for code in ReasonCode],
        "sign_purposes.v1.json": [item.value for item in SignPurpose],
        "signer_ops.v1.json": [item.value for item in SignerOp],
        "signing_use.v1.json": {
            "note": SIGNING_USE_NOTE,
            "sign_purposes": list(NOT_PRODUCED["sign_purposes"]),
            "signer_ops": list(NOT_PRODUCED["signer_ops"]),
        },
        "signer_results.v1.json": [item.value for item in SignerResult],
        "stages.v1.json": [item.value for item in Stage],
        "sub_states.v1.json": [item.value for item in SubState],
        "tags.v1.json": {"domains": DOMAIN_TAGS, "records": TAGS},
    }


def file_map() -> dict[str, bytes]:
    """Repo-relative path to the canonical file bytes."""
    files: dict[str, bytes] = {}
    for name, document in wire_documents().items():
        files["protocol/schemas/wire/" + name] = serialize(document)
    for name, document in registry_documents().items():
        files["protocol/schemas/registry/" + name] = serialize(document)
    return files


def bundle() -> dict[str, Any]:
    """The object printed by ``python -m wwaa_core.types.export``."""
    return {"registry": registry_documents(), "wire": wire_documents()}


def main() -> None:
    """Write the bundle to stdout and nothing else."""
    sys.stdout.write(json.dumps(bundle(), sort_keys=True))


if __name__ == "__main__":
    main()

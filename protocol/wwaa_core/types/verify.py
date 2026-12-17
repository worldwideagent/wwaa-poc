"""Independent-verifier socket records.

The node and the verifier each build one ``verify.import_report``. The two
reports match when their canonical bytes match. The report carries no
signature, so a signature cannot make equal reports compare unequal. A
boolean is not the evidence.

The socket records follow the signer socket's shape: a versioned request
with ``req_id`` and ``type``, and a response with ``req_id``, ``result`` and
``code``. This socket has no account id and no signed context.
"""

from __future__ import annotations

import copy
from enum import Enum
from typing import Any

from wwaa_core.errors import ReasonCode
from wwaa_core.types.bundle import BundleManifest
from wwaa_core.types.examples import D, ex
from wwaa_core.types.model import (
    Record,
    SchemaError,
    const,
    digest,
    enum,
    ident,
    index,
    ref,
    schema_field,
)


class VerifyOp(Enum):
    """The one operation on the verifier socket."""

    VERIFY_IMPORT = "VERIFY_IMPORT"


class VerifyResult(Enum):
    """Verifier outcome. ``VERIFIED`` returns a report. ``REFUSED`` does not."""

    VERIFIED = "VERIFIED"
    REFUSED = "REFUSED"


class ImportReport(Record):
    """Canonical import report. Two reports match when their canonical bytes match.

    No signature field. ``manifest_digest`` is the object digest of
    ``bundle.manifest``. ``items_verified`` counts the items checked.
    ``writer_fence`` may be null. ``unresolved_effects_digest`` is the digest
    the export and the rebind also name.
    """

    type_id = "verify.import_report"
    origin = "amendment 3; compared as canonical bytes, not as a boolean"
    fields = (
        schema_field(type_id),
        digest("manifest_digest"),
        index("items_verified"),
        digest("writer_fence", null=True),
        digest("unresolved_effects_digest"),
    )
    example = ex(
        type_id,
        manifest_digest=D(222),
        items_verified="1",
        writer_fence=None,
        unresolved_effects_digest=D(223),
    )


class VerifyRequest(Record):
    """Socket request from a node to an independent verifier.

    ``manifest`` is the bundle manifest to check. There is no signed context.
    """

    type_id = "verify.request"
    origin = "amendment 3; verifier socket, signer.request shape"
    fields = (
        schema_field(type_id),
        const("v", 1),
        ident("req_id"),
        enum("type", tuple(op.value for op in VerifyOp)),
        ref("manifest", "bundle.manifest"),
    )
    example = ex(
        type_id,
        v=1,
        req_id="req-1",
        type="VERIFY_IMPORT",
        manifest=copy.deepcopy(BundleManifest.example),
    )


class VerifyResponse(Record):
    """Socket response carrying one import report or a refusal.

    ``VERIFIED`` carries the report and no reason code. ``REFUSED`` carries
    a reason code and no report. The report's bytes are what a second report
    is compared with.
    """

    type_id = "verify.response"
    origin = "amendment 3; verifier socket, signer.response shape"
    fields = (
        schema_field(type_id),
        ident("req_id"),
        enum("result", tuple(item.value for item in VerifyResult)),
        enum("code", tuple(code.value for code in ReasonCode), null=True),
        ref("report", "verify.import_report", null=True),
    )
    example = ex(
        type_id,
        req_id="req-1",
        result="VERIFIED",
        code=None,
        report=copy.deepcopy(ImportReport.example),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        verified = obj["result"] == "VERIFIED"
        if verified:
            if obj["code"] is not None or obj["report"] is None:
                raise SchemaError("verify.response", "VERIFIED returns a report and no reason code")
            return
        if obj["code"] is None or obj["report"] is not None:
            raise SchemaError("verify.response", "REFUSED returns a reason code and no report")

"""App token claims, the active-state summary, and the bundle manifest.

Signing keys are never a field of the manifest or the summary (appendix L.9,
spec p.370). ``excluded`` counts what was left out and why.

Capabilities are exactly ``read``, ``draft``, ``ingest``, ``sealed.open``.
``handler`` is not a capability (RULINGS; reference C1 and C3 lose).
"""

from __future__ import annotations

import copy

from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import Stage
from wwaa_core.types.examples import D, ex
from wwaa_core.types.model import (
    Field,
    Record,
    amount,
    arr,
    asset,
    digest,
    enum,
    ident,
    index,
    integer,
    item,
    obj,
    ref,
    schema_field,
)
from wwaa_core.types.refs import ACCOUNT_REF_PATTERN

CAPABILITIES: tuple[str, ...] = ("read", "draft", "ingest", "sealed.open")
_HOLD_STATES = ("OPEN", "FROZEN", "SETTLED", "RELEASED", "COVERAGE_BREACH")
_EXCLUDED = ("SIGNING_KEYS", "LOCAL_ONLY")


def _acct(name: str) -> Field:
    return Field(name, "str", pattern=ACCOUNT_REF_PATTERN)


_BALANCE = (
    _acct("account_ref"),
    asset("asset_id"),
    amount("booked"),
    index("ref_epoch"),
)
_HOLD = (
    ident("hold_id"),
    asset("asset_id"),
    integer("exponent", minimum=0, maximum=18),
    amount("amount"),
    enum("state", _HOLD_STATES),
)
_SLICE = (
    ident("slice_id"),
    ident("hold_id"),
    asset("asset_id"),
    amount("amount"),
)
_LIABILITY = (
    _acct("account_ref"),
    asset("asset_id"),
    amount("amount"),
)
_EXCLUSION = (enum("reason", _EXCLUDED), index("count"))
_EXPORT_MAX = 64
_OPERATION = (
    ident("operation_id"),
    ident("idem_key"),
    enum("stage", tuple(stage.value for stage in Stage)),
)
_CARRY = (
    ident("hold_id"),
    amount("amount"),
    digest("anchor_digest"),
)
_BUDGET = (
    ident("budget_authority_id"),
    asset("asset_id"),
    integer("exponent", minimum=0, maximum=18),
    amount("spent_amount"),
    amount("held_amount", optional=True),
    amount("remaining_amount"),
)


def _digest_list(name: str) -> Field:
    return arr(name, item("digest"), min_items=0, max_items=_EXPORT_MAX, optional=True)


def _export_fields() -> tuple[Field, ...]:
    """Typed export lists. Each list holds at most 64 entries. All are optional."""
    return (
        _digest_list("term_cids"),
        _digest_list("mandate_digests"),
        _digest_list("approval_digests"),
        _digest_list("receipt_digests"),
        arr("operations", obj("_", _OPERATION), min_items=0, max_items=_EXPORT_MAX, optional=True),
        arr("carry_anchors", obj("_", _CARRY), min_items=0, max_items=_EXPORT_MAX, optional=True),
        obj("budget_state", _BUDGET, optional=True),
        digest("unresolved_effects_digest", optional=True),
    )


class TokenClaims(Record):
    """Claims an app token carries. The node mints the token; this is the body.

    PoC record. There is no ``handler`` capability.
    """

    type_id = "token"
    origin = "poc; capability set from RULINGS, not reference C1"
    fields = (
        schema_field(type_id),
        ident("account_id"),
        ident("node_id"),
        arr("capabilities", enum("_", CAPABILITIES), min_items=1, unique=True),
        index("expires_at"),
        ident("audience"),
    )
    example = ex(
        type_id,
        account_id="acct-a",
        node_id="node-1",
        capabilities=["read", "draft"],
        expires_at="100",
        audience="aud-1",
    )


class ActiveStateSummary(Record):
    """Domain-agnostic reading of balances, holds and unfinished operations.

    Appendix X item 6. Amounts carry an asset id so they are not bare numbers.
    The brief's hold line had no asset; the asset on each hold is a PoC addition.

    Optional export fields, each list capped at 64: ``term_cids``,
    ``mandate_digests``, ``approval_digests``, ``receipt_digests``,
    ``operations`` (operation id, idempotency key, stage), ``carry_anchors``,
    ``budget_state`` and ``unresolved_effects_digest``. Omitting them leaves
    a summary that predates them valid.
    """

    type_id = "active_state.summary"
    origin = "appendix X item 6, spec p.370; per-line asset is a PoC addition"
    fields = (
        schema_field(type_id),
        arr("balances", obj("_", _BALANCE), min_items=0),
        arr("holds", obj("_", _HOLD), min_items=0),
        arr("frozen_slices", obj("_", _SLICE), min_items=0),
        arr("liabilities", obj("_", _LIABILITY), min_items=0),
        arr("pending_operation_ids", ident("_"), min_items=0),
        arr("unknown_operation_ids", ident("_"), min_items=0),
        index("watermark"),
        *_export_fields(),
    )
    example = ex(
        type_id,
        balances=[
            {
                "account_ref": "spendable:acct-a",
                "asset_id": FIXTURE_ASSET_ID,
                "booked": "1000000",
                "ref_epoch": "1",
            }
        ],
        holds=[
            {
                "hold_id": "hold-1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "amount": "400000000",
                "state": "OPEN",
            }
        ],
        frozen_slices=[],
        liabilities=[],
        pending_operation_ids=["op-1"],
        unknown_operation_ids=["op-2"],
        watermark="4",
    )


class BundleManifest(Record):
    """Export manifest for an active-state bundle (spec p.370, appendix L.9).

    ``completeness`` is ``COMPLETE`` or ``TRUNCATED``. Signing keys are counted
    under ``excluded``, never copied into the manifest. The same optional
    export fields as ``active_state.summary`` may also sit on this record,
    each list capped at 64. The embedded summary carries them too when the
    sender fills the summary. The example omits the optional keys.
    """

    type_id = "bundle.manifest"
    origin = "spec p.370 and appendix L.9; summary embedded from appendix X"
    fields = (
        schema_field(type_id),
        index("snapshot_watermark"),
        digest("items_root"),
        digest("chain_head"),
        digest("checkpoint_digest"),
        digest("writer_fence", null=True),
        enum("completeness", ("COMPLETE", "TRUNCATED")),
        arr("excluded", obj("_", _EXCLUSION), min_items=0),
        ref("summary", "active_state.summary"),
        *_export_fields(),
    )
    example = ex(
        type_id,
        snapshot_watermark="4",
        items_root=D(93),
        chain_head=D(94),
        checkpoint_digest=D(95),
        writer_fence=None,
        completeness="COMPLETE",
        excluded=[{"reason": "SIGNING_KEYS", "count": "2"}],
        summary=copy.deepcopy(ActiveStateSummary.example),
    )

"""Apply one ledger operation to one journal.

``apply`` validates the frozen payload, dispatches through the registry, and
commits only when the handler's postings match the booked deltas. The same
operation id with the same body returns the stored result and posts nothing
(public draft idempotency, p. 126). A missing handler raises ``DispatchClosed``
and writes nothing.

The operation body digest covers the transaction header, the payload, and the
parsed supplement. Its tag is not in the frozen registry; see CHANGE REQUESTS.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, format_amount, format_index, loads_strict
from wwaa_core.dst import digest, digest_text, parse_digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.model import ID_PATTERN, SchemaError

from wwaa_ledger.handlers import register_all
from wwaa_ledger.handlers.books import Books
from wwaa_ledger.handlers.context import Frame, bind, reset
from wwaa_ledger.handlers.supplements import APPLY_BODY_TAG, canonical_supplement
from wwaa_ledger.journal import IdempotencyConflict, Journal, JournalError
from wwaa_ledger.sql.effects import Effect, PostingDraft
from wwaa_ledger.txtypes import PAYLOAD_TYPE, ZERO_POSTING_OPS, LedgerOp
from wwaa_ledger.txtypes import dispatch as dispatch_op

_TX_SCHEMA = "wwaa-poc/ledger.transaction/1"
_POSTING_SCHEMA = "wwaa-poc/ledger.posting/1"
_ID = re.compile(ID_PATTERN)
_HEADER = frozenset(
    {
        "schema",
        "tx_id",
        "op",
        "idem_key",
        "principal_id",
        "payload_digest",
        "reversal_of",
        "decision_ref",
        "postings",
    }
)


@dataclass(frozen=True, eq=False)
class ApplyResult:
    """The canonical result of one operation.

    Equality compares canonical bytes, so a replay matches the original even
    though ``replayed`` differs.
    """

    tx_id: str
    op: str
    replayed: bool
    ledger_epoch: int
    postings: tuple[Mapping[str, Any], ...]
    effects: Mapping[str, int]
    canonical: bytes

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ApplyResult):
            return NotImplemented
        return self.canonical == other.canonical

    def __hash__(self) -> int:
        return hash(self.canonical)


def _ident(value: Any, what: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise JournalError(f"{what} is not an identifier")
    return value


def _optional_digest(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise JournalError(f"{what} must be a digest or null")
    try:
        parse_digest_text(value)
    except ValueError as exc:
        raise JournalError(f"{what} is not a digest") from exc
    return value


def _header(transaction: Mapping[str, Any]) -> dict[str, Any]:
    unknown = sorted(set(transaction) - _HEADER)
    if unknown:
        raise JournalError(f"unknown transaction fields: {', '.join(unknown)}")
    if "schema" in transaction and transaction["schema"] != _TX_SCHEMA:
        raise JournalError("transaction schema is not ledger.transaction")
    try:
        op = LedgerOp(transaction["op"])
    except (KeyError, ValueError) as exc:
        raise JournalError("unknown ledger operation") from exc
    postings = transaction.get("postings", [])
    if not isinstance(postings, list):
        raise JournalError("postings must be a list")
    return {
        "tx_id": _ident(transaction.get("tx_id"), "tx_id"),
        "op": op,
        "idem_key": _ident(transaction.get("idem_key"), "idem_key"),
        "principal_id": _ident(transaction.get("principal_id"), "principal_id"),
        "payload_digest": _optional_digest(transaction.get("payload_digest"), "payload_digest"),
        "reversal_of": _optional_digest(transaction.get("reversal_of"), "reversal_of"),
        "decision_ref": _optional_digest(transaction.get("decision_ref"), "decision_ref"),
        "postings": postings,
    }


def _body_digest(header: Mapping[str, Any], payload: Mapping[str, Any], supplement: Mapping[str, Any]) -> str:
    document = {
        "payload": payload,
        "supplement": supplement,
        "transaction": {
            "decision_ref": header["decision_ref"],
            "idem_key": header["idem_key"],
            "op": header["op"].value,
            "payload_digest": header["payload_digest"],
            "postings": header["postings"],
            "principal_id": header["principal_id"],
            "reversal_of": header["reversal_of"],
            "tx_id": header["tx_id"],
        },
    }
    try:
        raw = dumps(document)
    except CanonicalError as exc:
        raise JournalError(str(exc)) from exc
    return digest_text(digest(APPLY_BODY_TAG, raw))


def _wire(postings: tuple[PostingDraft, ...]) -> list[dict[str, Any]]:
    wired: list[dict[str, Any]] = []
    for ordinal, posting in enumerate(postings):
        wired.append(
            {
                "schema": _POSTING_SCHEMA,
                "ordinal": format_index(ordinal),
                "account_ref": posting.account_ref,
                "asset_id": posting.asset_id,
                "exponent": posting.exponent,
                "direction": posting.direction,
                "amount": format_amount(posting.amount),
            }
        )
    return wired


def _replay(journal: Journal, tx_id: str, body: str) -> ApplyResult:
    stored = journal.operation(tx_id)
    if stored is None or stored.body_digest != body:
        raise IdempotencyConflict()
    raw = stored.result_json.encode("utf-8")
    try:
        parsed = loads_strict(raw, reject_noncanonical=True)
    except CanonicalError as exc:
        raise JournalError("stored result is not canonical") from exc
    return ApplyResult(
        tx_id=parsed["tx_id"],
        op=parsed["op"],
        replayed=True,
        ledger_epoch=int(parsed["ledger_epoch"]),
        postings=tuple(parsed["postings"]),
        effects=parsed["effects"],
        canonical=raw,
    )


def _check_effects(effects: Mapping[str, Any]) -> dict[str, int]:
    clean: dict[str, int] = {}
    for key, value in effects.items():
        if type(value) is not int:
            raise JournalError(f"effect {key} is not an integer")
        clean[key] = value
    return clean


def apply(
    journal: Journal,
    transaction: Mapping[str, Any],
    payload: Mapping[str, Any],
    supplement: Mapping[str, Any] | None = None,
    *,
    legacy_freeze_pair: bool = False,
) -> ApplyResult:
    """Apply ``transaction`` or return the stored result for the same operation id.

    ``payload`` is the frozen ``ledger.payload.*`` object. ``supplement`` carries
    the fields that payload does not (bond, default, fee weights, disposition
    awards, policy body). A different body under the same id raises
    ``IdempotencyConflict`` and posts nothing.
    """
    if not isinstance(payload, Mapping):
        raise JournalError("payload must be an object")
    header = _header(transaction)
    op: LedgerOp = header["op"]
    try:
        validated = validate(PAYLOAD_TYPE[op], dict(payload))
    except SchemaError as exc:
        raise JournalError(str(exc)) from exc
    expected_digest = digest_text(record_digest(PAYLOAD_TYPE[op], validated))
    if header["payload_digest"] != expected_digest:
        raise JournalError("payload digest does not match the payload")
    parsed = canonical_supplement(op, supplement)
    body = _body_digest(header, validated, parsed)
    if journal.operation(header["tx_id"]) is not None:
        return _replay(journal, header["tx_id"], body)
    if journal.operation_by_idem(header["principal_id"], op.value, header["idem_key"]) is not None:
        raise IdempotencyConflict()
    books = Books(journal)
    if "asset_id" in validated:
        # Money payloads name an asset. This PoC posts only the fixture asset.
        books.ensure_asset(str(validated["asset_id"]), int(validated["exponent"]))
    # Freeze is a flag with no value transfer. Old sealed blocks used a
    # balanced pair. Recompute that pair and verify it like any other posting.
    legacy_pair = op is LedgerOp.HOLD_FREEZE_SLICE and (legacy_freeze_pair or bool(header["postings"]))
    token = bind(Frame(journal, books, parsed, header["principal_id"], legacy_freeze_pair=legacy_pair))
    try:
        try:
            produced = dispatch_op(op, validated)
        except JournalError:
            raise
        except (ValueError, ArithmeticError, CanonicalError, SchemaError) as exc:
            raise JournalError(str(exc)) from exc
    finally:
        reset(token)
    if not isinstance(produced, Effect):
        raise JournalError("handler did not return an effect")
    if op in ZERO_POSTING_OPS or (op is LedgerOp.HOLD_FREEZE_SLICE and not legacy_pair):
        if produced.postings or produced.accounts:
            raise JournalError("zero-posting operation changed accounts")
    elif len(produced.postings) < 2:
        raise JournalError("posting operation returned fewer than two postings")
    wired = _wire(produced.postings)
    if header["postings"]:
        try:
            if dumps(header["postings"]) != dumps(wired):
                raise JournalError("submitted postings do not match the operation")
        except CanonicalError as exc:
            raise JournalError(str(exc)) from exc
    wire_tx = {
        "schema": _TX_SCHEMA,
        "tx_id": header["tx_id"],
        "op": op.value,
        "idem_key": header["idem_key"],
        "principal_id": header["principal_id"],
        "payload_digest": header["payload_digest"],
        "reversal_of": header["reversal_of"],
        "decision_ref": header["decision_ref"],
        "postings": wired,
    }
    try:
        validate("ledger.transaction", wire_tx)
    except SchemaError as exc:
        raise JournalError(str(exc)) from exc
    effects = _check_effects(produced.effects)
    result_obj = {
        "effects": effects,
        "ledger_epoch": books.epoch,
        "op": op.value,
        "postings": wired,
        "tx_id": header["tx_id"],
    }
    try:
        canonical = dumps(result_obj)
    except CanonicalError as exc:
        raise JournalError(str(exc)) from exc
    journal.commit(
        {
            "tx_id": header["tx_id"],
            "op": op.value,
            "idem_key": header["idem_key"],
            "principal_id": header["principal_id"],
            "payload_digest": header["payload_digest"],
            "reversal_of": header["reversal_of"],
            "decision_ref": header["decision_ref"],
            "ledger_epoch": books.epoch,
            "body_digest": body,
            "result_json": canonical.decode("ascii"),
        },
        produced,
    )
    return ApplyResult(
        tx_id=header["tx_id"],
        op=op.value,
        replayed=False,
        ledger_epoch=books.epoch,
        postings=tuple(wired),
        effects=effects,
        canonical=canonical,
    )


register_all()

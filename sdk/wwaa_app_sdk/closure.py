"""Opt-in local v5.6 demonstration adapter, separate from generated bindings."""

from __future__ import annotations

import re
from typing import Any, Literal, NotRequired, TypedDict

import httpx
from pydantic import BaseModel, ConfigDict, Field

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
ROOT = "/agent/v1/commerce-close/1.0"
_OPERATION = r"^[0-9a-f]{32}$"
_SCOPE_FIELDS = ("principal_scope", "owner_set_digest", "slice_id")
_TERM_FIELDS = ("quote_digest", "term_cid")
_Disposition = Literal["PENDING", "FENCED_UNUSED", "EFFECT_FINAL", "EFFECT_REVERSED"]


class ClosureRefused(httpx.HTTPStatusError):
    """The owner answered with HTTP 4xx and did not carry out the request.

    ``detail`` is the owner's reason. ``operation_id`` names the operation that
    stands in the way, when the owner gave one.
    """

    def __init__(self, response: httpx.Response) -> None:
        try:
            body = response.json()
        except ValueError:
            body = None
        body = body if isinstance(body, dict) else {}
        detail, operation_id = body.get("detail"), body.get("operation_id")
        self.status_code = response.status_code
        self.detail = detail if isinstance(detail, str) else ""
        self.operation_id = operation_id if isinstance(operation_id, str) else None
        super().__init__(
            f"The owner answered HTTP {self.status_code}. {self.detail}".strip(),
            request=response.request,
            response=response,
        )


class _Decision(TypedDict):
    op: str
    version: int
    disposition: _Disposition
    request_id: NotRequired[str]


class _Receipt(TypedDict):
    schema: str
    role: str
    issuer_id: str
    owner_epoch: str
    principal_scope: str
    slice_id: str
    term_cid: str
    quote_digest: str
    owner_set_digest: str
    owner_operation_id: str
    fence_version: str
    provider_id: str
    original_operation_id: str
    action_intent_digest: str
    disposition: _Disposition
    effect_refs: list[str]
    evidence_digests: list[str]
    child_refs: list[Any]
    signature: str


class _Record(TypedDict):
    decision: _Decision
    receipts: list[_Receipt]


class _View(BaseModel):
    """Check that one reply is consistent in itself.

    This client does not verify signatures. The owner checks the signed evidence
    against its journal, so use this client only with an owner that you trust.
    """

    model_config = ConfigDict(strict=True)
    profile: str
    operation_id: str = Field(pattern=_OPERATION)
    generation: int = Field(gt=0)
    target: Literal["A", "B", "C"]
    intent_digest: str = Field(min_length=1)
    disposition: _Disposition
    recovery: Literal["OK", "UNRESOLVED", "REVIEW", "COVERAGE_BREACH"]
    closed: bool
    executable: bool
    replacement_funded: bool
    replacement_price: int = Field(default=8, gt=0)
    current: bool
    available: int = Field(ge=0)
    held_for_review: int = Field(ge=0)
    next_check: str | None
    instruction: dict[str, Any]
    owner_key: str = Field(min_length=1)
    instruction_signature: str = Field(min_length=1)
    history: list[_Record] = Field(min_length=1)


def _check_evidence(record: _Record, instruction: dict[str, Any]) -> None:
    """Refuse owner records that name other terms, open children or no evidence."""
    receipts = record["receipts"]
    outcome = record["decision"]["disposition"]
    owned = {r["owner_operation_id"] for r in receipts}
    if len(owned) != len(receipts) or not all(name.strip() for name in owned):
        raise ValueError("Owner records without their own operation identifiers")
    for receipt in receipts:
        if receipt["child_refs"]:
            raise ValueError("Child operations need their own records before this one can close")
        if any(receipt[k] != instruction[k] for k in _TERM_FIELDS):
            raise ValueError("Owner record for a different quote or different terms")
        if outcome != "PENDING" and not any(ref.strip() for ref in receipt["evidence_digests"]):
            raise ValueError("Final owner record without evidence")
        if bool(receipt["effect_refs"]) != (outcome in ("EFFECT_FINAL", "EFFECT_REVERSED")):
            raise ValueError("Effect references do not match the outcome")


def _issuers(record: _Record) -> dict[str, tuple[str, str]]:
    return {r["role"]: (r["issuer_id"], r["owner_epoch"]) for r in record["receipts"]}


def _validate_view(raw: Any, *, op: str | None = None, digest: str | None = None) -> _View:
    item = _View.model_validate(raw)
    if item.profile != PROFILE or (op is not None and item.operation_id != op):
        raise ValueError("Unexpected owner profile or operation")
    if digest is not None and item.intent_digest != digest:
        raise ValueError("Unexpected original intent")
    instruction = item.instruction
    if (
        instruction.get("original_operation_id") != item.operation_id
        or instruction.get("provider_id") != item.target
        or type(instruction.get("generation")) is not int
        or instruction["generation"] != item.generation
        or not item.owner_key.strip()
        or not item.instruction_signature.strip()
        or any(
            not isinstance(instruction.get(k), str) or not instruction[k].strip()
            for k in _SCOPE_FIELDS + _TERM_FIELDS
        )
    ):
        raise ValueError("Mismatched booking instruction")
    # Older local instructions omitted both fields. This owner has one
    # exclusive choice per principal and binds new instructions to that scope.
    if "choice_id" in instruction or "predecessor" in instruction:
        previous = instruction.get("predecessor")
        if (
            instruction.get("choice_id") != instruction["principal_scope"]
            or "predecessor" not in instruction
            or (item.generation == 1 and previous is not None)
        ):
            raise ValueError("Mismatched choice or predecessor")
        if item.generation > 1 and (
            not isinstance(previous, str)
            or not re.fullmatch(_OPERATION, previous)
            or previous == item.operation_id
        ):
            raise ValueError("Invalid predecessor")
    pending = item.disposition == "PENDING"
    released = item.disposition in ("FENCED_UNUSED", "EFFECT_REVERSED")
    if (
        (pending and item.recovery == "OK")
        or (not pending and item.recovery == "UNRESOLVED")
        or (item.executable and not (pending and item.current and item.recovery == "UNRESOLVED"))
        or item.closed != (released and item.recovery == "OK")
        or (not item.current and (not released or item.recovery == "COVERAGE_BREACH"))
        or (item.recovery != "OK" and not item.next_check)
        or (item.current and item.held_for_review and item.recovery in ("OK", "UNRESOLVED"))
        or (item.replacement_funded and (item.recovery != "OK" or item.available < item.replacement_price))
    ):
        raise ValueError("Inconsistent booking state")
    expected = ["EFFECT_FINAL", item.disposition] if item.disposition == "EFFECT_REVERSED" else [item.disposition]
    if [entry["decision"]["disposition"] for entry in item.history] != expected:
        raise ValueError("Mismatched decision history")
    for version, record in enumerate(item.history, start=0 if pending else 1):
        decision, receipts = record["decision"], record["receipts"]
        if decision["op"] != item.operation_id or decision["version"] != version:
            raise ValueError("Unexpected operation or decision version")
        if len(receipts) != 3 or {r["role"] for r in receipts} != {"ORDER", "INVENTORY", "PAYMENT"}:
            raise ValueError("Incomplete owner records")
        if _issuers(record) != _issuers(item.history[0]):
            raise ValueError("Changed owner within decision history")
        if any(
            r["schema"] != PROFILE
            or not r["signature"].strip()
            or not r["issuer_id"].strip()
            or not r["owner_epoch"].strip()
            or r["fence_version"] != str(version)
            or any(r[k] != instruction[k] for k in _SCOPE_FIELDS)
            or r["provider_id"] != item.target
            or r["original_operation_id"] != item.operation_id
            or r["action_intent_digest"] != item.intent_digest
            or r["disposition"] != decision["disposition"]
            for r in receipts
        ):
            raise ValueError("Mismatched owner records")
        _check_evidence(record, instruction)
    return item


class ClosureClient:
    """Read status without rebroadcasting, and explicitly request any mutation."""

    def __init__(self, token: str, *, client: httpx.Client | None = None, owner_port: int = 8096) -> None:
        if type(owner_port) is not int or not 1 <= owner_port <= 65535:
            raise ValueError("Invalid local owner port")
        if client is None:
            client = httpx.Client(base_url=f"http://127.0.0.1:{owner_port}", timeout=5.0, trust_env=False)
        self.client = client
        self._headers = {"Authorization": f"Bearer {token}"}

    def close(self) -> None:
        self.client.close()

    def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.client.request(
            method, ROOT + path, headers=self._headers, follow_redirects=False, **kwargs
        )
        if response.is_client_error:
            raise ClosureRefused(response)
        if not response.is_success:
            # The owner can fail after it has recorded the effect, so this is no refusal.
            raise httpx.HTTPStatusError(
                f"HTTP {response.status_code} does not say whether the owner carried out the request. "
                "Read the operation's status before any new request.",
                request=response.request,
                response=response,
            )
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("Invalid owner response")
        return result

    def timeline(self) -> list[dict[str, Any]]:
        result = self._call("GET", "")
        items = result.get("operations")
        if result.get("profile") != PROFILE or not isinstance(items, list):
            raise ValueError("Unsupported owner timeline")
        seen = set()
        previous = None
        for index in reversed(range(len(items))):
            item = _validate_view(items[index])
            if (
                item.operation_id in seen
                or item.current != (index == 0)
                or item.generation != len(items) - index
            ):
                raise ValueError("Inconsistent operation timeline")
            if previous is not None:
                # The owner's timeline is a single snapshot. Current balances
                # and authority are shared, while provider and intent may change.
                if (
                    item.owner_key != previous.owner_key
                    or item.available != previous.available
                    or (item.recovery == "REVIEW") != (previous.recovery == "REVIEW")
                    or _issuers(item.history[0]) != _issuers(previous.history[0])
                    or any(item.instruction[k] != previous.instruction[k] for k in _SCOPE_FIELDS)
                    or ("predecessor" in previous.instruction and "predecessor" not in item.instruction)
                    or item.instruction.get("predecessor", previous.operation_id) != previous.operation_id
                ):
                    raise ValueError("Mixed owner snapshots or broken predecessor chain")
            seen.add(item.operation_id)
            previous = item
        return items

    def prepare(
        self,
        target: str,
        previous: str | None = None,
        *,
        previous_generation: int | None = None,
        confirm_need: bool = False,
        request_id: str | None = None,
    ) -> str:
        """Reserve one stay and return its operation identifier.

        Choose a new ``request_id`` for each reservation and store it first. If
        the reply is lost, call again with the same values. The owner then returns
        the operation that the first call created. Without a ``request_id`` a
        second call is refused, and ``timeline`` shows whether the first one worked.
        """
        if target not in ("A", "B", "C"):
            raise ValueError("Invalid offer")
        if previous is None:
            if previous_generation is not None or confirm_need is not False:
                raise ValueError("Unexpected replacement details")
        else:
            self._path(previous)
            if type(previous_generation) is not int or previous_generation < 1:
                raise ValueError("Missing predecessor generation")
            if confirm_need is not True:
                raise ValueError("Confirm the remaining need for a stay")
        body: dict[str, Any] = {
            "target": target,
            "previous": previous,
            "previous_generation": previous_generation,
            "confirm_need": confirm_need,
        }
        if request_id is not None:
            if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 128:
                raise ValueError("Invalid request identifier")
            body["request_id"] = request_id
        result = self._call("POST", "/prepare", json=body)
        op = result.get("operation_id")
        self._path(op)
        if op == previous:
            raise ValueError("Owner returned the previous operation")
        return op

    @staticmethod
    def _path(op: str) -> str:
        if not isinstance(op, str) or not re.fullmatch(_OPERATION, op):
            raise ValueError("Invalid operation identifier")
        return "/" + op

    def status(self, op: str) -> dict[str, Any]:
        result = self._call("GET", self._path(op) + "/status")
        _validate_view(result, op=op)
        return result

    def submit(self, op: str, action: str, digest: str) -> dict[str, Any]:
        if action not in ("EXECUTE", "CLOSE", "REVERSE") or not isinstance(digest, str) or not digest.strip():
            raise ValueError("Unsupported operation")
        request_id = f"{action}:{op}"
        result = self._call(
            "POST",
            self._path(op) + "/" + action,
            json={"intent_digest": digest, "request_id": request_id},
        )
        item = _validate_view(result, op=op, digest=digest)
        ack = result.get("acknowledgement")
        # A retried execution can acknowledge the original charge even after a later refund.
        if (
            not isinstance(ack, dict)
            or ack.get("request_id") != request_id
            or type(ack.get("version")) is not int
            or ack["version"] < 1
            or not any(entry["decision"]["version"] == ack["version"] for entry in item.history)
        ):
            raise ValueError("Mismatched command acknowledgement")
        if action == "REVERSE" and (
            item.disposition != "EFFECT_REVERSED"
            or ack["version"] != 2
            or item.history[-1]["decision"].get("request_id") != request_id
        ):
            raise ValueError("Mismatched remedy acknowledgement")
        return result

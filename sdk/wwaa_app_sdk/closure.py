"""Opt-in local v5.6 demonstration adapter, separate from generated bindings."""

from __future__ import annotations

import re
from typing import Any, Literal, TypedDict

import httpx
from pydantic import BaseModel, ConfigDict, Field

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
ROOT = "/agent/v1/commerce-close/1.0"
_OPERATION = r"^[0-9a-f]{32}$"
_Disposition = Literal["PENDING", "FENCED_UNUSED", "EFFECT_FINAL", "EFFECT_REVERSED"]


class _Decision(TypedDict):
    op: str
    version: int
    disposition: _Disposition


class _Receipt(TypedDict):
    schema: str
    role: str
    provider_id: str
    original_operation_id: str
    action_intent_digest: str
    disposition: _Disposition
    signature: str


class _Record(TypedDict):
    decision: _Decision
    receipts: list[_Receipt]


class _View(BaseModel):
    """Check the fields used by the checkout. The owner verifies the signed evidence."""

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
    current: bool
    available: int
    held_for_review: int = Field(ge=0)
    next_check: str | None
    instruction: dict[str, Any]
    history: list[_Record] = Field(min_length=1)


def _validate_view(raw: Any, *, op: str | None = None, digest: str | None = None) -> _View:
    item = _View.model_validate(raw)
    if item.profile != PROFILE or (op is not None and item.operation_id != op):
        raise ValueError("Unexpected owner profile or operation")
    if digest is not None and item.intent_digest != digest:
        raise ValueError("Unexpected original intent")
    if (
        item.instruction.get("original_operation_id") != item.operation_id
        or item.instruction.get("provider_id") != item.target
        or item.instruction.get("generation") != item.generation
    ):
        raise ValueError("Mismatched booking instruction")
    pending = item.disposition == "PENDING"
    released = item.disposition in ("FENCED_UNUSED", "EFFECT_REVERSED")
    if (
        (pending and item.recovery == "OK")
        or (not pending and item.recovery == "UNRESOLVED")
        or (item.executable and not (pending and item.current and item.recovery == "UNRESOLVED"))
        or item.closed != (released and item.recovery == "OK")
        or (not item.current and not released)
        or (item.recovery != "OK" and not item.next_check)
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
        if any(
            r["schema"] != PROFILE
            or not r["signature"].strip()
            or r["provider_id"] != item.target
            or r["original_operation_id"] != item.operation_id
            or r["action_intent_digest"] != item.intent_digest
            or r["disposition"] != decision["disposition"]
            for r in receipts
        ):
            raise ValueError("Mismatched owner records")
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
        response.raise_for_status()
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
        for index, raw in enumerate(items):
            item = _validate_view(raw)
            if (
                item.operation_id in seen
                or item.current != (index == 0)
                or item.generation != len(items) - index
            ):
                raise ValueError("Inconsistent operation timeline")
            seen.add(item.operation_id)
        return items

    def prepare(
        self,
        target: str,
        previous: str | None = None,
        *,
        previous_generation: int | None = None,
        confirm_need: bool = False,
    ) -> str:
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
        result = self._call(
            "POST",
            "/prepare",
            json={
                "target": target,
                "previous": previous,
                "previous_generation": previous_generation,
                "confirm_need": confirm_need,
            },
        )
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
        return result

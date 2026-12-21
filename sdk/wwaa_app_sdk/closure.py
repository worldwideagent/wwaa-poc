"""Opt-in local v5.6 demonstration adapter, separate from generated bindings."""

from __future__ import annotations

import re
from typing import Any

import httpx

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
ROOT = "/agent/v1/commerce-close/1.0"


class ClosureClient:
    """Read status without rebroadcasting, and explicitly request any mutation."""

    def __init__(self, token: str, *, client: httpx.Client | None = None) -> None:
        self.client = client or httpx.Client(base_url="http://127.0.0.1:8096", timeout=5.0, trust_env=False)
        self._headers = {"Authorization": f"Bearer {token}"}

    def close(self) -> None:
        self.client.close()

    def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.client.request(
            method, ROOT + path, headers=self._headers, follow_redirects=False, **kwargs
        )
        response.raise_for_status()
        return response.json()

    def timeline(self) -> list[dict[str, Any]]:
        result = self._call("GET", "")
        if result.get("profile") != PROFILE:
            raise ValueError("Unsupported owner profile")
        return result["operations"]

    def prepare(self, target: str, previous: str | None = None) -> str:
        return self._call("POST", "/prepare", json={"target": target, "previous": previous})["operation_id"]

    @staticmethod
    def _path(op: str) -> str:
        if not re.fullmatch("[0-9a-f]{32}", op):
            raise ValueError("Invalid operation identifier")
        return "/" + op

    def status(self, op: str) -> dict[str, Any]:
        return self._call("GET", self._path(op) + "/status")

    def submit(self, op: str, action: str, digest: str) -> dict[str, Any]:
        if action not in ("EXECUTE", "CLOSE", "REVERSE"):
            raise ValueError("Unsupported operation")
        return self._call("POST", self._path(op) + "/" + action, json={"intent_digest": digest})

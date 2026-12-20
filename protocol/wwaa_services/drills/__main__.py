"""A demo-only HTTP listener for the six predefined policy checks."""
from __future__ import annotations

import hmac
import os
from collections import OrderedDict
from datetime import datetime, timezone
from threading import Lock
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request

NAMES = frozenset(f"rt{n}" for n in range(1, 7))


def run_check(name: str) -> dict[str, Any]:
    if name == "rt4":
        from .decisions import check
        return check()
    if name == "rt5":
        from .control_pair import check
        return check()
    from .checks import check as check_policy
    return check_policy(name)


def build_app(enabled: bool, token: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    lock = Lock()
    completed: OrderedDict[str, dict[str, Any]] = OrderedDict()

    @app.get("/healthz")
    def health() -> dict[str, bool]:
        return {"ready": True, "enabled": bool(enabled and token)}

    if not enabled or not token:
        return app

    @app.post("/v1/redteam/{name}")
    def exercise(name: str, request: Request) -> dict[str, Any]:
        if name not in NAMES:
            raise HTTPException(404)
        if not hmac.compare_digest(request.headers.get("authorization", "").encode(), f"Bearer {token}".encode()):
            raise HTTPException(401)
        key = request.headers.get("idempotency-key", "")
        if not key or len(key) > 192 or request.headers.get("content-length", "0") != "0" or request.query_params:
            raise HTTPException(400)
        # Each run owns the measurement interval for its local signer counters.
        with lock:
            if key in completed:
                if completed[key]["attack_id"] != name:
                    raise HTTPException(409)
                return completed[key]
            result = run_check(name)
            completed[key] = {**result, "attack_id": name, "ran_at": datetime.now(timezone.utc).isoformat()}
            if len(completed) > 128:
                completed.popitem(last=False)
            return completed[key]

    return app


if __name__ == "__main__":
    app = build_app(os.getenv("WWAA_DEMO_HOOKS") == "1", os.getenv("WWAA_CONTROL_TOKEN", ""))
    config = uvicorn.Config(app, os.environ["WWAA_BIND_ADDRESS"], int(os.environ["WWAA_PORT"]), access_log=False)
    uvicorn.Server(config).run()

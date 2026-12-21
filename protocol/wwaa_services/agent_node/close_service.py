"""Authenticated, loopback-only v5.6 demo extension. No live rail adapters."""

import os
import time
from pathlib import Path
from secrets import compare_digest
from typing import Literal

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from .commerce_close import PROFILE, Conflict, LocalCommerce


class Prepare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    previous: str | None
    target: Literal["A", "B", "C"]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent_digest: str


def create_service(owner: LocalCommerce, token: str) -> FastAPI:
    """One app grant controls this disposable principal and no other store."""
    if len(token) < 32 or not token.isascii():
        raise ValueError("Choose a random local demo token of at least 32 ASCII characters")

    def check(authorization: str = Header(default="")) -> None:
        if not compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401)

    api = FastAPI(
        version="5.6", docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(check)]
    )
    root = "/agent/v1/commerce-close/1.0"

    @api.exception_handler(Conflict)
    def rejected(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @api.get(root)
    def timeline():
        return {"profile": PROFILE, "operations": owner.timeline(int(time.time()))}

    @api.post(root + "/prepare")
    def prepare(request: Prepare):
        return {"operation_id": owner.prepare(request.target, int(time.time()), previous=request.previous)}

    @api.get(root + "/{op}/status")
    def status(op: str):
        return owner.status(op, int(time.time()))

    @api.post(root + "/{op}/{action}")
    def submit(op: str, action: Literal["EXECUTE", "CLOSE", "REVERSE"], request: Request):
        return owner.submit(op, action, int(time.time()), intent_digest=request.intent_digest)

    return api


if __name__ == "__main__":
    uvicorn.run(
        create_service(LocalCommerce(Path(os.environ["WWAA_CLOSE_DB"])), os.environ["WWAA_CLOSE_TOKEN"]),
        port=8096,
    )

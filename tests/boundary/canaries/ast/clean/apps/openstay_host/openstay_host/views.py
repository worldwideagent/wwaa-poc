"""Clean application operations: display opaque values and call the SDK."""

from __future__ import annotations

import json
import secrets
import uuid

Amount = str
MoneyAmount = str
exposure: Amount | None = None


def request_id() -> str:
    return str(uuid.uuid4())


def anti_forgery_token() -> str:
    return secrets.token_urlsafe()


def idempotency_key() -> str:
    return secrets.token_hex() + secrets.token_bytes(8).hex()


def tokens_match(left: str, right: str) -> bool:
    return secrets.compare_digest(left, right)


def encode_preview(amount: MoneyAmount | None) -> str:
    return json.dumps({"amount": amount})

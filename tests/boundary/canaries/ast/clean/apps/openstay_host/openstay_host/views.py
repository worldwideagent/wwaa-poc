"""Clean application operations: display opaque values and call the SDK."""

import json
import uuid


def request_id() -> str:
    return str(uuid.uuid4())


def encode_preview(amount: str) -> str:
    return json.dumps({"amount": amount})

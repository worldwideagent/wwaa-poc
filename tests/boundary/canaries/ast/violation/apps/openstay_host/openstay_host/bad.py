"""Canary collection for application-side protocol operations."""

import hashlib  # noqa: F401
import hmac  # noqa: F401
import importlib  # noqa: F401
import json
import secrets  # noqa: F401
import socket
import uuid
import zlib
from zlib import crc32  # noqa: F401

import cryptography  # noqa: F401
import oqs  # noqa: F401


def violations(amount: str, preview):
    copied_total = preview.total
    converted = int(copied_total)
    payload = json.dumps({}, sort_keys=True)
    values = (
        copied_total + 1,
        converted * 2,
        uuid.uuid3(uuid.NAMESPACE_DNS, "id"),
        uuid.uuid5(uuid.NAMESPACE_DNS, "id"),
        zlib.crc32(b"data"),
        socket.AF_UNIX,
        importlib.import_module("wwaa_core"),
        __import__("wwaa_core"),
        eval("1"),
        exec("pass"),
        payload,
        secrets.token_urlsafe(),
        secrets.randbelow(10),
        hmac.new(),
        hashlib.shake_256(),
        oqs,
        cryptography,
    )
    return values

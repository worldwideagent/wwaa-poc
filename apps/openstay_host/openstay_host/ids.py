"""Non-semantic identifiers used by browser form submissions."""


def operation_key() -> str:
    """Return an idempotency key for one rendered form submission."""
    from secrets import token_hex

    return token_hex(18)

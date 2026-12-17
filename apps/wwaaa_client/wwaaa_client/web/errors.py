"""Failures the screens turn into HTML. No stack traces reach the browser."""


class ClientError(Exception):
    """A request the app itself rejects, before or instead of a node call."""

    def __init__(self, status_code: int, title: str, message: str) -> None:
        self.status_code = status_code
        self.title = title
        self.message = message
        super().__init__(message)

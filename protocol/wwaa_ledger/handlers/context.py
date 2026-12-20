"""Per-apply context for handlers.

``dispatch`` passes only the payload. The journal, the working books and the
parsed supplement sit in a context variable for the duration of that call.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from wwaa_ledger.handlers.books import Books
from wwaa_ledger.journal import Journal, JournalError


@dataclass(frozen=True)
class Frame:
    """What one handler may read besides its payload."""

    journal: Journal
    books: Books
    supplement: Mapping[str, Any]
    principal_id: str = ""
    legacy_freeze_pair: bool = False


_FRAME: ContextVar[Frame] = ContextVar("wwaa_ledger_apply_frame")


def frame() -> Frame:
    """Return the frame ``apply`` installed. Refuse a handler that was called alone."""
    try:
        return _FRAME.get()
    except LookupError as exc:
        raise JournalError("ledger handler called outside apply") from exc


def bind(value: Frame) -> Any:
    """Set the frame. ``apply`` resets the token in a finally block."""
    return _FRAME.set(value)


def reset(token: Any) -> None:
    """Restore the frame that was current before ``bind``."""
    _FRAME.reset(token)

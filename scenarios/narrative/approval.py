"""Replaceable driver for the trusted owner-console approval pages.

The console is a separate package and origin. Defaults name the real inbox,
confirmation code, and cold-root button. This package's tests serve the same
labels from a fake console.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .browser import Browser, Page


class ApprovalDriver(Protocol):
    """The one trusted-page operation needed by Act 1."""

    def approve(self, browser: Browser, origin: str, *, within: str = "") -> Page:
        """Open one pending request, type back its code, and return the result page."""
        ...


@dataclass(frozen=True)
class OwnerConsoleApproval:
    """Drive an inbox, a per-approval code card, and its confirmation form."""

    inbox_link: str = "Review Verified Card"
    inbox_within: str = "Issue Root Mandate"
    code_element_id: str = "approval-code-display"
    code_field: str = "approval_code"
    approve_button: str = "Approve & Sign with Cold Root"

    def approve(self, browser: Browser, origin: str, *, within: str = "") -> Page:
        """Approve through visible pages only; never read a key or call a service API."""
        page = browser.open_entry(origin)
        page = page.click(self.inbox_link, within=within or self.inbox_within)
        code = page.text_for_id(self.code_element_id)
        return page.submit(self.approve_button, fields={self.code_field: code})

"""Replaceable driver for the trusted owner-console approval pages.

The console is a separate package and origin. These defaults describe the small
page contract used by the fake console in this package's tests; integrators can
adapt labels here without teaching the narrative about protocol APIs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .browser import Browser, Page


class ApprovalDriver(Protocol):
    """The one trusted-page operation needed by Act 1."""

    def approve(self, browser: Browser, origin: str) -> Page:
        """Open the pending request, type back its code, and return the result page."""
        ...


@dataclass(frozen=True)
class OwnerConsoleApproval:
    """Drive an inbox, a per-approval code card, and its confirmation form."""

    inbox_link: str = "Review mandate"
    code_element_id: str = "approval-code"
    code_field: str = "Approval code"
    approve_button: str = "Approve mandate"

    def approve(self, browser: Browser, origin: str) -> Page:
        """Approve through visible pages only; never read a key or call a service API."""
        page = browser.open_entry(origin)
        page = page.click(self.inbox_link)
        code = page.text_for_id(self.code_element_id)
        return page.submit(self.approve_button, fields={self.code_field: code})

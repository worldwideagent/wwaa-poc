"""Scripted demo users that interact exclusively through server-rendered pages."""

from .act1 import Step, format_micro, load_act1_steps
from .approval import ApprovalDriver, OwnerConsoleApproval
from .browser import Browser, BrowserError, ExpectationError, ForeignOriginError, Page, UnreachableURLError
from .runner import NarrativeRunner, RunReport, StepResult, main

__all__ = [
    "ApprovalDriver",
    "Browser",
    "BrowserError",
    "ExpectationError",
    "ForeignOriginError",
    "NarrativeRunner",
    "OwnerConsoleApproval",
    "Page",
    "RunReport",
    "Step",
    "StepResult",
    "UnreachableURLError",
    "format_micro",
    "load_act1_steps",
    "main",
]

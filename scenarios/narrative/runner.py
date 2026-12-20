"""Execute narrative page rows and produce a concise, secret-free step report."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO

import httpx

from .act1 import Step, load_act1_steps
from .approval import ApprovalDriver, OwnerConsoleApproval
from .browser import Browser, BrowserError, ExpectationError, Page

_DEFAULT_ORIGINS = {
    "guest": "http://guest.localhost:8081",
    "host": "http://host.localhost:8082",
    "owner": "http://owner.localhost:8088",
    "control": "http://control.localhost:8084",
    "inspector": "http://inspector.localhost:8080",
}
_ENV_NAMES = {
    "guest": "WWAA_GUEST_ORIGIN",
    "host": "WWAA_HOST_ORIGIN",
    "owner": "WWAA_OWNER_ORIGIN",
    "control": "WWAA_CONTROL_ORIGIN",
    "inspector": "WWAA_INSPECTOR_ORIGIN",
}
# Longer than the apps' 30 s ledger write. A cold mandate approval returns after finality.
_LEDGER_TIMEOUT = 40.0
_PAGE_TIMEOUT = 30.0


@dataclass(frozen=True)
class StepResult:
    """The observable outcome of one attempted page row."""

    step: str
    persona: str
    action: str
    outcome: str
    milliseconds: float
    expectation: tuple[str, ...]
    excerpt: str = ""
    error: str = ""


@dataclass(frozen=True)
class RunReport:
    """All attempted rows; a failed row stops dependent story actions."""

    act: str
    steps: tuple[StepResult, ...]

    @property
    def ok(self) -> bool:
        """True only when every attempted row passed and no row failed."""
        return bool(self.steps) and all(step.outcome == "PASS" for step in self.steps)

    @property
    def exit_code(self) -> int:
        """Process status: zero only for a completely successful run."""
        return 0 if self.ok else 1

    def to_json(self) -> str:
        """Serialize visible outcomes without cookies, form values, or response markup."""
        return json.dumps({"act": self.act, "ok": self.ok, "steps": [asdict(step) for step in self.steps]}, indent=2)


class NarrativeRunner:
    """Drive Act rows through independent persona browsers over HTTP."""

    def __init__(
        self,
        origins: dict[str, str],
        *,
        steps: Sequence[Step],
        approval: ApprovalDriver | None = None,
        transport: httpx.BaseTransport | None = None,
        output: TextIO | None = None,
    ) -> None:
        self.origins = {name: value.rstrip("/") for name, value in origins.items()}
        self.steps = tuple(steps)
        self.approval = approval or OwnerConsoleApproval()
        self.output = output or sys.stdout
        self.browsers = {
            "sam": Browser(
                "sam",
                (self.origins["guest"], self.origins["owner"]),
                transport=transport,
                timeout=_LEDGER_TIMEOUT,
            ),
            "alex": Browser(
                "alex",
                (self.origins["host"], self.origins["owner"]),
                transport=transport,
                timeout=_LEDGER_TIMEOUT,
            ),
            "demo": Browser(
                "demo",
                (self.origins["control"],),
                transport=transport,
                timeout=_PAGE_TIMEOUT,
            ),
            "reviewer": Browser(
                "reviewer",
                (self.origins["inspector"],),
                transport=transport,
                timeout=_PAGE_TIMEOUT,
            ),
        }

    def run(self) -> RunReport:
        """Run rows in order, print one timed line per row, and close every client."""
        results: list[StepResult] = []
        pages: dict[str, Page] = {}
        page_names: dict[str, str] = {}
        try:
            for step in self.steps:
                started = time.perf_counter()
                try:
                    page = self._execute(step, pages, page_names)
                    page.expect(*step.expectation)
                except (BrowserError, LookupError, ValueError, httpx.HTTPError) as exc:
                    elapsed = round((time.perf_counter() - started) * 1000, 3)
                    excerpt = ""
                    browser = self.browsers.get(step.persona)
                    if browser is not None:
                        try:
                            excerpt = browser.page.excerpt()
                        except BrowserError:
                            pass
                    expected = exc.expected if isinstance(exc, ExpectationError) else " | ".join(step.expectation)
                    result = StepResult(
                        step.step_id,
                        step.persona,
                        step.action,
                        "FAIL",
                        elapsed,
                        (expected,),
                        excerpt,
                        type(exc).__name__,
                    )
                    results.append(result)
                    self._log(result)
                    print(f"  step: {step.step_id}", file=self.output)
                    print(f"  expectation: {expected}", file=self.output)
                    print(f"  page excerpt: {excerpt}", file=self.output)
                    break
                elapsed = round((time.perf_counter() - started) * 1000, 3)
                result = StepResult(
                    step.step_id,
                    step.persona,
                    step.action,
                    "PASS",
                    elapsed,
                    step.expectation,
                )
                results.append(result)
                self._log(result)
        finally:
            for browser in self.browsers.values():
                browser.close()
        return RunReport("act1", tuple(results))

    def _execute(self, step: Step, pages: dict[str, Page], page_names: dict[str, str]) -> Page:
        browser = self.browsers[step.persona]
        page = pages.get(step.persona)
        if page is None or page_names.get(step.persona) != step.page:
            page = browser.open_entry(self.origins[step.page])
        if step.action == "open":
            page = browser.open_entry(self.origins[step.page])
        elif step.action == "click":
            page = page.click(step.label, within=step.within)
            if step.step_id == "guest-open-quote":
                # Alex's issue response can precede the guest's read view.
                # Reload only this GET, never the issue or acceptance forms.
                page = browser.poll(*step.expectation, retry_while="Waiting for the host's quote")
        elif step.action == "fill_submit":
            page = page.submit(step.button, fields=step.fields)
        elif step.action == "expect":
            pass
        elif step.action == "poll":
            page = browser.poll(
                *step.expectation,
                attempts=step.attempts,
                interval=step.interval,
                timeout=step.timeout,
            )
        elif step.action == "approve":
            page = self.approval.approve(browser, self.origins["owner"], within=step.within)
        else:
            raise ValueError(f"unknown narrative action {step.action!r}")
        pages[step.persona] = page
        page_names[step.persona] = step.page
        return page

    def _log(self, result: StepResult) -> None:
        print(
            f"{result.outcome} step={result.step} persona={result.persona} "
            f"action={result.action} outcome={result.outcome.lower()} ms={result.milliseconds:.3f}",
            file=self.output,
        )


def default_origins() -> dict[str, str]:
    """Read public page origins from the environment, with documented local defaults."""
    return {name: os.environ.get(_ENV_NAMES[name], value) for name, value in _DEFAULT_ORIGINS.items()}


def list_steps(steps: Sequence[Step], output: TextIO | None = None) -> None:
    """Print the story without opening any HTTP client or page."""
    stream = output or sys.stdout
    for step in steps:
        expected = " | ".join(step.expectation)
        print(f"{step.step_id}\t{step.persona}\t{step.page}\t{step.action}\t{expected}", file=stream)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for the one currently implemented act."""
    parser = argparse.ArgumentParser(prog="python -m scenarios.narrative")
    parser.add_argument("act", choices=("act1",))
    parser.add_argument("--list", action="store_true", help="print steps without running them")
    parser.add_argument("--report", type=Path, help="write a JSON step report")
    for name in _DEFAULT_ORIGINS:
        parser.add_argument(f"--{name}-origin", help=f"public {name} page origin")
    parser.add_argument("--region", default=os.environ.get("WWAA_ACT1_REGION", "lakes"))
    parser.add_argument("--access-code", default=os.environ.get("WWAA_ACT1_ACCESS_CODE", "code-184206"))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested act and return its process exit status."""
    args = build_parser().parse_args(argv)
    steps = load_act1_steps(region=args.region, access_code=args.access_code)
    if args.list:
        list_steps(steps)
        return 0
    origins = default_origins()
    for name in origins:
        supplied = getattr(args, f"{name}_origin")
        if supplied:
            origins[name] = supplied
    runner = NarrativeRunner(origins, steps=steps)
    report = runner.run()
    if args.report:
        args.report.write_text(report.to_json() + "\n", encoding="utf-8")
    return report.exit_code

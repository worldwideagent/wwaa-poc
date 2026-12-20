"""Executed inside scenario-runner. Pause the page walk for SDK observations."""

from __future__ import annotations

import io
import sys
from pathlib import Path

from scenarios.narrative.act1 import load_act1_steps
from scenarios.narrative.runner import NarrativeRunner, StepResult, default_origins


class ObservedStory(NarrativeRunner):
    """Only the step name and status cross the pipe, never page or form contents."""

    def _execute(self, step, pages, page_names):
        page = super()._execute(step, pages, page_names)
        if step.step_id == "alex-send-access":
            self.access_code = step.fields["Access code"]
        if step.step_id == "guest-open-access" and page.text_for_id("door-code") != self.access_code:
            raise ValueError("sealed delivery did not match the submitted code")
        return page

    def _log(self, result: StepResult) -> None:
        print(result.outcome, result.step, flush=True)
        if result.outcome == "PASS" and sys.stdin.readline() != "continue\n":
            # A failed controller check closes the pipe. Keep that diagnosis
            # visible instead of producing a second traceback from the child.
            raise SystemExit(1)


if __name__ == "__main__":
    report = ObservedStory(default_origins(), steps=load_act1_steps(), output=io.StringIO()).run()
    if report.ok:
        Path("/tmp/act1-report.json").write_text(report.to_json() + "\n", encoding="utf-8")
    raise SystemExit(report.exit_code)

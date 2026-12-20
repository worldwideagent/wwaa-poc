"""The follow-on bookings use the same public forms as the first stay."""
from __future__ import annotations

from dataclasses import replace

from scenarios.fixtures import load_fixture

from .act1 import Step, format_micro, load_act1_steps


def _clock(offset: int, hours: int) -> list[Step]:
    """Use one public preset between actions. The ledger still applies every hour."""
    epoch = offset + hours
    if epoch == 168:
        button = f"To hold limit (epoch 168) +{hours} h to 7-day hold limit"
    else:
        button = f"+{hours} hours Move to epoch {epoch}"
    return [
        Step(f"clock-open-{offset}", "demo", "control", "open", ("Clock",)),
        Step(f"clock-to-{epoch}", "demo", "control", "fill_submit",
             ("Demo clock advanced forward", f"Epoch {epoch}"), button=button),
    ]


def booking(number: int) -> list[Step]:
    """Run after publishing the offer. A separate guest mandate funds each stay."""
    act = load_fixture("acts")["acts"][number - 1]
    locked = format_micro(act["amounts"]["locked"]["micro"])
    title = "Instant checkout" if number == 2 else "Flexible stay"
    mandate = "Include a verifier fee" if number == 2 else "Allow a dispute and export"
    previous = {s.step_id: s for s in load_act1_steps(region="Historic district",
                                                       access_code=f"access-{number}-2486")}

    def row(name: str, **changes: object) -> Step:
        return replace(previous[name], step_id=f"a{number}-{name}", **changes)

    return [
        row("guest-open-mandate"), row("guest-mandate-page"), row("guest-request-mandate", button=mandate),
        row("sam-approve-mandate"), row("guest-open-search"), row("guest-search-region"),
        Step(f"a{number}-open-provider", "alex", "host", "open", ("Listing editor",)),
        row("alex-open-stays-for-quote"), row("alex-issue-quote"),
        row("guest-open-listing", within=title),
        row("guest-open-quote", expectation=("Pinned quote", f"Total to be locked {locked}")),
        row("guest-accept-quote"), row("guest-ask-agent-book", expectation=("Decision ALLOW", "Stage CONFIRMED")),
        row("alex-open-stays"), row("alex-stay-inbox"), row("alex-send-access"),
        Step(f"a{number}-home", "sam", "guest", "open", ("Trips",)),
        row("guest-open-trips-for-checkout"), row("guest-checkout-trip", within=title),
        row("guest-access-page"), row("guest-open-access"),
    ]


def load_act2_steps() -> tuple[Step, ...]:
    """Register, review, book, consult and observe the final allocation on Maya's page."""
    def maya(name: str, action: str, button: str, *expect: str) -> Step:
        return Step("a2-" + name, "maya", "publisher", action, expect, button=button,
                    attempts=40, interval=1.0, timeout=110.0)

    def modules(name: str, label: str, *expect: str) -> Step:
        return Step("a2-" + name, "alex", "host", "fill_submit", expect, button=label)

    def show(name: str, text: str) -> Step:
        return Step("a2-" + name, "alex", "host", "click", (text,), label="Modules")

    rows = {s.step_id: s for s in load_act1_steps()}
    return (
        maya("publisher", "open", "", "Request publisher mandate"),
        maya("publisher-mandate", "fill_submit", "Request publisher mandate", "Owner approval hand-off"),
        Step("a2-authorize-publisher", "maya", "owner", "approve", ("APPROVED",), within="maya"),
        maya("publish-page", "open", "", "Publish Module"),
        maya("publish", "fill_submit", "Publish Module & BOM (Unsigned Draft)", "ALLOW"),
        Step("a2-host", "alex", "host", "open", ("Modules",)),
        show("modules", "Ingest as an Episode"),
        modules("ingest", "Ingest as an Episode", "Captured as an Episode"),
        modules("validate", "Validate and request promotion", "Owner approval required"),
        Step("a2-owner", "alex", "owner", "approve", ("APPROVED",), within="alex"),
        show("verify-promotion", "Promoted to Procedures"),
        modules("request-verifier", "Request verifier mandate", "Verifier approval requested"),
        Step("a2-authorize-verifier", "alex", "owner", "approve", ("APPROVED",), within="alex"),
        show("verify-consultation", "Verifier mandate active"),
        modules("offer", "Publish instant checkout offer", "Instant checkout published"),
        *booking(2),
        *_clock(96, 72),
        show("consult-page", "Consult verifier"),
        modules("consult", "Consult verifier", "ALLOW"),
        maya("requests", "open", "", "Consultations"),
        maya("wait-result", "poll", "", "PASS"),
        replace(rows["guest-open-trips-for-checkout"], step_id="a2-trips"),
        replace(rows["guest-checkout-trip"], step_id="a2-trip", within="Instant checkout"),
        *(replace(rows[key], step_id="a2-" + key) for key in (
            "guest-open-checkout", "guest-submit-observation", "alex-open-stays-for-checkout",
            "alex-submit-observation",
        )),
        maya("settlement", "poll", "", "SETTLED", "7.000000", "1.680000", "1.120000", "0.062350"),
    )


def load_exit_steps() -> tuple[Step, ...]:
    """Create a disputed stay and request a writer change in the owner's console."""
    return (
        Step("a3-host", "alex", "host", "open", ("Modules",)),
        Step("a3-modules", "alex", "host", "click", ("Publish single-hold offer",), label="Modules"),
        Step("a3-offer", "alex", "host", "fill_submit", ("Single hold published",),
             button="Publish single-hold offer"),
        *booking(3),
        *_clock(168, 48),
        Step("a3-wallet", "sam", "guest", "click", ("Dispute part of the stay", "50.000000"), label="Wallet"),
        Step("a3-dispute", "sam", "guest", "fill_submit",
             ("Decision ALLOW", "Frozen for review", "50.000000"), button="Dispute part of the stay"),
        Step("a3-export", "sam", "guest", "fill_submit", ("Export NEEDS_APPROVAL",),
             button="Request wallet export"),
        Step("a3-rebind", "sam", "owner", "approve", ("APPROVED",), within="sam"),
    )


def download_wallet(origin: str) -> int:
    """Hold the opaque download in the persona's private temporary filesystem."""
    import os
    from pathlib import Path

    from .browser import Browser

    target = Path("/tmp/active-bundle.json")
    with Browser("sam", (origin,), timeout=180) as user:
        user.open_entry(origin).click("Wallet").expect("Download approved bundle")
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            try:
                raw = user.download("Download approved bundle")
                stream.write(raw)
            except BaseException:
                target.unlink(missing_ok=True)
                raise
    print(f"PASS downloaded {len(raw)} bytes from the outgoing wallet")
    return 0


def load_resume_steps() -> tuple[Step, ...]:
    """Resume after the host has verified the three outgoing services stopped."""
    def visit(key: str, link: str, text: str) -> Step:
        return Step("a3-" + key, "nomad", "nomad", "click", (text,), label=link)

    def send(key: str, button: str, text: str) -> Step:
        return Step("a3-" + key, "nomad", "nomad", "fill_submit", (text,), button=button)

    rows = {s.step_id: s for s in load_act1_steps()}
    return (
        visit("import-form", "Import", "Upload exported active-state bundle"),
        Step("a3-import", "nomad", "nomad", "upload", ("Your stay is on Nomad",),
             button="Verify & Import Active-State Bundle"),
        Step("a3-reconcile", "nomad", "nomad", "reconcile", ("IMPORTED", "CONFIRMED", "50.000000")),
        visit("permissions", "Mandate", "Allow only checkout"),
        send("request-permissions", "Request Mandate (Link to Owner Console)", "Handoff ready"),
        Step("a3-approve", "nomad", "owner", "approve", ("APPROVED",), within="sam"),
        *_clock(216, 24),
        visit("stay", "Stay", "Frozen dispute slice"),
        visit("checkout", "Checkout", "Submit checkout observation"),
        send("checkout-observe", "Submit checkout observation", "The node confirmed the checkout observation"),
        *(replace(rows[key], step_id="a3-" + key) for key in (
            "alex-open-stays-for-checkout", "alex-submit-observation",
        )),
        *_clock(240, 8),
        visit("dispute-stay", "Stay", "Partial dispute"),
        visit("dispute-view", "Partial dispute", "50.000000"),
        send("refund", "Request a full refund of the frozen slice", "ALLOW"),
        Step("a3-refresh", "alex", "host", "open", ("Stays",)),
        Step("a3-resolve", "alex", "host", "click", ("Resolve the disputed stay",), label="Stays"),
        Step("a3-confirm", "alex", "host", "fill_submit", ("ALLOW",), button="Co-sign refund to Sam"),
    )


def load_drill_steps() -> tuple[Step, ...]:
    """Require observed results from all six controls."""
    return (
        Step("checks", "demo", "control", "open", ("Run RT1",)),
        *(Step(f"rt{i}", "demo", "control", "fill_submit", (f"RT{i} · PASS",), button=f"Run RT{i}")
          for i in range(1, 7)),
        Step("results", "demo", "control", "expect", ("6 of 6 passed",)),
    )

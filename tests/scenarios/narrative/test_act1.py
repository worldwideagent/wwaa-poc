"""Act 1 through merged guest, host, control, and fake-owner ASGI applications."""

from __future__ import annotations

import ast
import io
import json
from dataclasses import dataclass, replace
from pathlib import Path

import httpx
import pytest
from openstay_host import FixtureState, InMemoryHostDataPort
from openstay_host import create_app as create_host_app
from wwaaa_client.app import create_app as create_guest_app
from wwaaa_client.fixture import OFFER_ID, FixturePort
from wwaaa_client.settings import Settings

from scenarios.control.app import create_app as create_control_app
from scenarios.control.catalog import build_clock_presets
from scenarios.control.config import ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.models import ClockState
from scenarios.fixtures import load_fixture
from scenarios.narrative.act1 import Step, fixture_variables, format_micro, load_act1_steps
from scenarios.narrative.approval import OwnerConsoleApproval
from scenarios.narrative.later import load_act2_steps, load_exit_steps, load_resume_steps
from scenarios.narrative.runner import NarrativeRunner, default_origins, main
from tests.scenarios.narrative.fakes import FakeApprovalSite, FakeInspectorSite, HostRouter, SyncASGITransport

pytestmark = pytest.mark.unit

_ORIGINS = {
    "guest": "http://guest.localhost:8081",
    "host": "http://host.localhost:8082",
    "owner": "http://owner.localhost:8088",
    "control": "http://control.localhost:8084",
    "inspector": "http://inspector.localhost:8080",
}


@dataclass
class StandaloneWorld:
    """Public-host ASGI routing and the mutable fixture ports behind it."""

    transport: SyncASGITransport
    guest: FixturePort
    host: InMemoryHostDataPort
    control: InMemoryControlPort
    owner: FakeApprovalSite


def standalone_world(host_state: FixtureState = FixtureState.SETTLED) -> StandaloneWorld:
    """Mount all four public origins in one process without opening a socket."""
    guest_port = FixturePort.at("ready")
    host_port = InMemoryHostDataPort(host_state)
    control_port = InMemoryControlPort.for_state("on")
    owner_site = FakeApprovalSite(public_origin=_ORIGINS["owner"], accounts=("sam", "alex"))
    guest = create_guest_app(
        guest_port,
        Settings(
            ui_bind="127.0.0.1:8081",
            node_url="",
            app_token="",
            public_origin=_ORIGINS["guest"],
            inspector_origin=_ORIGINS["inspector"],
        ),
    )
    host = create_host_app(host_port, public_origin=_ORIGINS["host"])
    control = create_control_app(
        control_port,
        settings=ControlSettings(public_origin=_ORIGINS["control"]),
    )
    router = HostRouter(
        {
            "guest.localhost": guest,
            "host.localhost": host,
            "control.localhost": control,
            "owner.localhost": owner_site,
            "inspector.localhost": FakeInspectorSite(),
        }
    )
    return StandaloneWorld(SyncASGITransport(router), guest_port, host_port, control_port, owner_site)


def run_selected(world: StandaloneWorld, step_ids: set[str]) -> tuple[NarrativeRunner, object, str]:
    """Run a coherent subset of Act 1 and return its runner, report, and log."""
    steps = [step for step in load_act1_steps() if step.step_id in step_ids]
    output = io.StringIO()
    runner = NarrativeRunner(_ORIGINS, steps=steps, transport=world.transport, output=output)
    report = runner.run()
    return runner, report, output.getvalue()


def test_standalone_host_publish_and_bond() -> None:
    """Alex publishes the exact fixture title and sees fixture amounts through real host forms."""
    world = standalone_world()
    _, report, log = run_selected(world, {"host-open-listing", "host-publish-offer", "host-check-bond"})
    assert report.exit_code == 0, log
    title = load_fixture("strings")["strings"]["listing_title"]
    assert world.host.get_listing().title == title
    assert world.host.get_listing().coarse_region == "lakes"
    assert world.host.draft_requests[-1][0].action_kind == "PUBLISH"


@pytest.mark.parametrize(
    ("state", "expected_reads", "success"),
    [("delayed", 2, True), ("waiting", 8, False), ("wrong-amount", 2, False)],
)
def test_quote_refreshes_only_while_waiting(monkeypatch, state, expected_reads, success) -> None:
    """An eventually visible quote gets one acceptance. A stale or wrong quote gets none."""
    monkeypatch.setattr("scenarios.narrative.browser.time.sleep", lambda _: None)
    steps = [s for s in load_act1_steps() if s.step_id in {"guest-open-quote", "guest-accept-quote"}]
    requests = []

    def serve(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        requests.append((request.method, path))
        if path == "/":
            body = '<a href="/quote">See the quote</a>'
        elif path == "/quote":
            if state == "waiting" or len(requests) == 2:
                body = "<p>Waiting for the host's quote</p>"
            elif state == "wrong-amount":
                body = "<p>Pinned quote Price 999.000000</p>"
            else:
                body = " ".join(steps[0].expectation)
                body += '<form method="post" action="/accept"><button>Accept quote</button></form>'
        else:
            body = " ".join(steps[1].expectation)
        return httpx.Response(200, text=f"<html><body>{body}</body></html>", headers={"Content-Type": "text/html"})

    report = NarrativeRunner(_ORIGINS, steps=steps, transport=httpx.MockTransport(serve)).run()
    assert report.ok is success
    expected = [("GET", "/")] + [("GET", "/quote")] * expected_reads
    if success:
        expected.append(("POST", "/accept"))
    else:
        assert report.steps[-1].step == "guest-open-quote"
    assert requests == expected


def test_standalone_guest_book_reconcile_access_checkout_and_receipt() -> None:
    """Sam's complete fixture-supported journey uses only guest links and forms."""
    world = standalone_world()
    quote = world.guest.world.quotes[OFFER_ID]
    world.guest.world.quotes[OFFER_ID] = replace(quote, accepted=False)
    step_ids = {
        "guest-open-search",
        "guest-search-region",
        "guest-open-listing",
        "guest-open-quote",
        "guest-accept-quote",
        "guest-ask-agent-book",
        "guest-see-lost-ack",
        "guest-reconcile-booking",
        "guest-open-trip",
        "guest-access-page",
        "guest-open-access",
        "guest-open-trips-for-checkout",
        "guest-checkout-trip",
        "guest-open-checkout",
        "guest-submit-observation",
        "guest-await-interim-receipt",
        "guest-final-receipt-bom",
    }
    steps = [step for step in load_act1_steps() if step.step_id in step_ids]
    # The final BOM row is valid on the checked-out receipt; release has its own xfail below.
    output = io.StringIO()
    report = NarrativeRunner(_ORIGINS, steps=steps, transport=world.transport, output=output).run()
    assert report.exit_code == 0, output.getvalue()
    assert world.guest.booking_count() == 1
    assert world.guest.world.signer_calls == 3
    assert world.guest.world.ops["op-1"].stage == "SETTLED"


def test_standalone_host_access_observation_and_settlement() -> None:
    """Alex's independent fixture supports sealed-delivery and observation forms."""
    world = standalone_world(FixtureState.HOLD_CONFIRMED)
    step_ids = {"alex-open-stays", "alex-stay-inbox", "alex-send-access", "alex-submit-observation"}
    _, report, log = run_selected(world, step_ids)
    assert report.exit_code == 0, log
    assert world.host.sealed_requests[-1][0].plaintext == "code-184206"
    assert world.host.draft_requests[-1][0].action_kind == "OBSERVE"

    settled_world = standalone_world(FixtureState.SETTLED)
    _, settled_report, settled_log = run_selected(
        settled_world,
        {"alex-verify-settlement", "alex-await-settlement"},
    )
    assert settled_report.exit_code == 0, settled_log


def test_standalone_control_fault_and_clock_to_96h() -> None:
    """The control persona arms the closed fault and reaches +72 h then +96 h via visible buttons."""
    world = standalone_world()
    step_ids = {
        "control-arm-lost-ack",
        "control-drop-ack",
        "control-open-checkout-clock",
        "control-advance-72h",
        "control-open-release-clock",
        "control-advance-96h",
    }
    _, report, log = run_selected(world, step_ids)
    assert report.exit_code == 0, log
    snapshot = world.control.get_snapshot()
    assert snapshot.clock.epoch == 96
    assert snapshot.faults.drop_ack_armed is True


def test_empty_host_requests_provider_mandate() -> None:
    """An empty host listing asks for a provider mandate and shows the hand-off card."""
    world = standalone_world(FixtureState.EMPTY)
    _, report, log = run_selected(world, {"alex-request-mandate"})
    assert report.exit_code == 0, log
    assert world.host.pending_approval() is not None


def test_reviewer_inspects_a_verified_block_and_a_tampered_copy() -> None:
    """Beat 5 opens the inspector, reads a verified block, and sees the tamper check fail."""
    world = standalone_world()
    _, report, log = run_selected(
        world,
        {"reviewer-open-inspector", "reviewer-inspect-block", "reviewer-tamper-check"},
    )
    assert report.exit_code == 0, log


def test_alex_reaches_the_owner_console_and_the_reviewer_reaches_the_inspector() -> None:
    """Alex can approve on the owner origin. The reviewer opens the inspector origin."""
    world = standalone_world()
    runner = NarrativeRunner(_ORIGINS, steps=(), transport=world.transport)
    try:
        runner.browsers["alex"].open_entry(_ORIGINS["owner"]).expect("Issue Root Mandate")
        runner.browsers["reviewer"].open_entry(_ORIGINS["inspector"]).expect("Latest finalized checkpoint")
    finally:
        for browser in runner.browsers.values():
            browser.close()


@pytest.mark.xfail(
    reason=(
        "RUNNER-STANDALONE: the guest mandate form exists. A full fixture run still stops because "
        "the settled host has no Request provider mandate button, owner approval does not grant "
        "that mandate, the host fixture shows two identical quote buttons, and the guest and host "
        "ports do not share quotes, holds, or the release receipt."
    ),
    strict=False,
)
def test_full_act1_standalone_stops_at_missing_mandate_request() -> None:
    """The whole story remains an expected failure until trusted approval and live state exist."""
    world = standalone_world()
    _, report, log = run_selected(world, {step.step_id for step in load_act1_steps()})
    assert report.exit_code == 0, log


@pytest.mark.xfail(
    reason=(
        "RUNNER-FIXTURE: the guest fixture releases a hold only through FixturePort._release, "
        "not through the host HOLD_RELEASE page, and the two ports do not share that hold."
    ),
    strict=False,
)
def test_release_receipt_requires_real_node_clock_effect() -> None:
    """The +96 h control alone cannot mutate the standalone guest's recorded receipt."""
    world = standalone_world()
    supported = {
        "guest-open-search",
        "guest-search-region",
        "guest-open-listing",
        "guest-open-quote",
        "guest-ask-agent-book",
        "guest-reconcile-booking",
        "guest-open-trips-for-checkout",
        "guest-checkout-trip",
        "guest-open-checkout",
        "guest-submit-observation",
        "guest-await-release-receipt",
    }
    steps = [
        replace(step, attempts=1, interval=0, timeout=0)
        for step in load_act1_steps()
        if step.step_id in supported
    ]
    output = io.StringIO()
    report = NarrativeRunner(_ORIGINS, steps=steps, transport=world.transport, output=output).run()
    assert report.exit_code == 0, output.getvalue()


def test_planted_expectation_fails_closed_and_never_prints_form_secrets(tmp_path: Path) -> None:
    """A planted wrong expectation names its step, returns one, and prints only safe page text."""
    world = standalone_world()
    output = io.StringIO()
    planted = Step("planted-wrong-text", "sam", "guest", "open", ("PLANTED MISSING EXPECTATION",))
    report = NarrativeRunner(_ORIGINS, steps=(planted,), transport=world.transport, output=output).run()
    assert report.exit_code == 1
    log = output.getvalue()
    assert "planted-wrong-text" in log
    assert "PLANTED MISSING EXPECTATION" in log
    assert "page excerpt:" in log
    assert "csrf" not in log.lower()
    report_file = tmp_path / "report.json"
    report_file.write_text(report.to_json() + "\n", encoding="utf-8")
    payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["steps"][0]["step"] == "planted-wrong-text"


def test_list_flag_and_fixture_formatting(capsys: pytest.CaptureFixture[str]) -> None:
    """Listing needs no pages, and every amount is rendered by string slicing."""
    assert main(("act1", "--list")) == 0
    listed = capsys.readouterr().out
    assert "host-publish-offer" in listed
    assert "guest-final-receipt-bom" in listed
    assert format_micro("500402792") == "500.402792"
    assert format_micro("1") == "0.000001"
    assert format_micro("0") == "0.000000"
    title = load_fixture("strings")["strings"]["listing_title"]
    assert any(title in step.expectation for step in load_act1_steps())


def _index(steps: tuple[Step, ...], step_id: str) -> int:
    return next(index for index, step in enumerate(steps) if step.step_id == step_id)


def test_story_follows_the_real_stack_order() -> None:
    """Quote, accept, then the lost ack; Sam checks out before Alex; Alex releases after +96 h."""
    steps = load_act1_steps()
    quote = _index(steps, "alex-issue-quote")
    accept = _index(steps, "guest-accept-quote")
    drop = _index(steps, "control-drop-ack")
    book = _index(steps, "guest-ask-agent-book")
    assert quote < accept < drop
    assert book == drop + 1
    assert not any(step.persona == "demo" for step in steps[drop + 1 : book])
    assert not any(step.persona == "sam" and step.action == "fill_submit" for step in steps[drop:book])
    assert _index(steps, "guest-submit-observation") < _index(steps, "alex-submit-observation")
    release = _index(steps, "alex-release-hold")
    assert _index(steps, "control-advance-96h") < release < _index(steps, "guest-await-release-receipt")
    booked = next(step for step in steps if step.step_id == "guest-ask-agent-book")
    assert "Decision INDETERMINATE" in booked.expectation
    assert "Sub-state PENDING" in booked.expectation
    checkout = next(step for step in steps if step.step_id == "guest-checkout-trip")
    assert checkout.label == "Open booking"
    assert checkout.within == load_fixture("strings")["strings"]["listing_title"]
    opened = next(step for step in steps if step.step_id == "guest-open-access")
    assert "Door code" in opened.expectation


def test_polls_cover_another_personas_ledger_block() -> None:
    """A poll that follows someone else's ledger action waits; settlement and release use the long budget."""
    steps = load_act1_steps()
    long = {"alex-await-settlement", "guest-await-interim-receipt", "guest-await-release-receipt"}
    for index, step in enumerate(steps):
        if step.action != "poll":
            continue
        previous = steps[index - 1]
        if previous.persona != step.persona:
            assert step.attempts >= 2
            assert step.timeout >= 6
        if step.persona == "alex":
            assert previous.persona == "alex"
            assert previous.action == "click"
        if step.step_id in long:
            assert (step.attempts, step.interval, step.timeout) == (30, 1.0, 30.0)
    trip = next(step for step in steps if step.step_id == "guest-open-trip")
    assert trip.action == "poll"
    assert trip.expectation == ("Booked once", "Access code")
    assert (trip.attempts, trip.interval, trip.timeout) == (10, 0.5, 6.0)


def test_story_never_names_the_fixture_operation_id() -> None:
    """Page assertions use visible copy. The fixture id op-1 is not a real operation id."""
    raw = Path("scenarios/narrative/act1.json").read_text(encoding="utf-8")
    assert "op-1" not in raw
    assert "{operation_id}" not in raw
    assert "operation_id" not in fixture_variables(region="lakes", access_code="code-184206")
    for step in load_act1_steps():
        blob = "\n".join((step.button, step.label, step.within, *step.expectation, *step.fields.values()))
        assert "op-1" not in blob


def test_release_clock_button_matches_the_checkout_detail() -> None:
    """At epoch 72 the +24 h control says the host releases the hold."""
    presets = build_clock_presets(ClockState(epoch=72), controls_enabled=True)
    plus = next(item for item in presets if item.key == "plus_24h")
    step = next(step for step in load_act1_steps() if step.step_id == "control-advance-96h")
    assert step.button == f"{plus.label} {plus.detail}"
    # A single forward step between public actions preserves the four
    # milestones while each advance still accounts for every ledger epoch.
    later = (*load_act2_steps(), *load_exit_steps(), *load_resume_steps())
    clock = [step for step in later if step.step_id.startswith("clock-to-")]
    epochs = (96, 168, 216, 240, 248)
    assert [s.step_id for s in clock] == [f"clock-to-{n}" for n in epochs[1:]]
    for before, after, row in zip(epochs[:-1], epochs[1:], clock, strict=True):
        presets = build_clock_presets(ClockState(epoch=before), controls_enabled=True)
        assert row.button in {
            f"{item.label} {item.detail}" for item in presets if item.hours_delta == after - before
        }


def test_console_driver_names_the_real_approval_controls() -> None:
    """The driver targets the owner console's inbox, code, and cold-root button."""
    driver = OwnerConsoleApproval()
    assert driver.inbox_link == "Review Verified Card"
    assert driver.inbox_within == "Issue Root Mandate"
    assert driver.code_element_id == "approval-code-display"
    assert driver.code_field == "approval_code"
    assert driver.approve_button == "Approve & Sign with Cold Root"


def test_runner_waits_for_ledger_writes_and_opens_the_inspector(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sam and Alex outlast a 30 s app write. The reviewer reads the inspector origin."""
    monkeypatch.setenv("WWAA_INSPECTOR_ORIGIN", "http://inspector.example:9090")
    origins = default_origins()
    assert origins["inspector"] == "http://inspector.example:9090"
    runner = NarrativeRunner(origins, steps=())
    try:
        assert runner.browsers["sam"]._client.timeout.read == 150
        assert runner.browsers["alex"]._client.timeout.read == 150
        assert runner.browsers["demo"]._client.timeout.read > 300
        assert runner.browsers["reviewer"]._client.timeout.read >= 30
        assert runner.origins["inspector"] == "http://inspector.example:9090"
    finally:
        for browser in runner.browsers.values():
            browser.close()


def test_narrative_imports_stay_on_the_http_harness_boundary() -> None:
    """No narrative module can import an app, SDK, protocol package, or demo-control internals."""
    allowed_absolute = {"httpx", "scenarios.fixtures"}
    for source in Path("scenarios/narrative").glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                root = ".".join(name.split(".")[:2])
                assert name.split(".")[0] not in {"wwaaa_client", "openstay_host", "wwaa_app_sdk", "wwaa_core", "wwaa_ledger", "wwaa_services"}
                assert root in allowed_absolute or name.split(".")[0] in {
                    "__future__",
                    "argparse",
                    "collections",
                    "dataclasses",
                    "html",
                    "json",
                    "os",
                    "pathlib",
                    "sys",
                    "time",
                    "types",
                    "typing",
                    "urllib",
                }

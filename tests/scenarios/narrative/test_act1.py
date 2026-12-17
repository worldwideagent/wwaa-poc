"""Act 1 through merged guest, host, control, and fake-owner ASGI applications."""

from __future__ import annotations

import ast
import io
import json
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from openstay_host import FixtureState, InMemoryHostDataPort
from openstay_host import create_app as create_host_app
from wwaaa_client.app import create_app as create_guest_app
from wwaaa_client.fixture import FixturePort
from wwaaa_client.settings import Settings

from scenarios.control.app import create_app as create_control_app
from scenarios.control.config import ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.fixtures import load_fixture
from scenarios.narrative.act1 import Step, format_micro, load_act1_steps
from scenarios.narrative.runner import NarrativeRunner, main
from tests.scenarios.narrative.fakes import FakeApprovalSite, HostRouter, SyncASGITransport

pytestmark = pytest.mark.unit

_ORIGINS = {
    "guest": "http://guest.localhost:8081",
    "host": "http://host.localhost:8082",
    "owner": "http://owner.localhost:8088",
    "control": "http://control.localhost:8084",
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
    owner_site = FakeApprovalSite(public_origin=_ORIGINS["owner"])
    guest = create_guest_app(
        guest_port,
        Settings(
            ui_bind="127.0.0.1:8081",
            node_url="",
            app_token="",
            public_origin=_ORIGINS["guest"],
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
    assert world.host.draft_requests[-1][0].action_kind == "OFFER_PUBLISH"


def test_standalone_guest_book_reconcile_access_checkout_and_receipt() -> None:
    """Sam's complete fixture-supported journey uses only guest links and forms."""
    world = standalone_world()
    step_ids = {
        "guest-open-search",
        "guest-search-region",
        "guest-open-listing",
        "guest-open-quote",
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
        "guest-final-receipt-bom",
    }
    steps = [step for step in load_act1_steps() if step.step_id in step_ids]
    # The final BOM row is valid on the checked-out receipt; release has its own xfail below.
    output = io.StringIO()
    report = NarrativeRunner(_ORIGINS, steps=steps, transport=world.transport, output=output).run()
    assert report.exit_code == 0, output.getvalue()
    assert world.guest.booking_count() == 1
    assert world.guest.world.signer_calls == 2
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
    _, settled_report, settled_log = run_selected(settled_world, {"alex-verify-settlement"})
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


@pytest.mark.xfail(
    reason="RUNNER-STANDALONE: the guest has no Request mandate form and a real node/owner console is required",
    strict=False,
)
def test_full_act1_standalone_stops_at_missing_mandate_request() -> None:
    """The whole story remains an expected failure until trusted approval and live state exist."""
    world = standalone_world()
    _, report, log = run_selected(world, {step.step_id for step in load_act1_steps()})
    assert report.exit_code == 0, log


@pytest.mark.xfail(
    reason="RUNNER-LIVE-NODE: standalone FixturePort has no +96 h node-side HOLD_RELEASE effect",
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
    assert format_micro("500391598") == "500.391598"
    assert format_micro("1") == "0.000001"
    assert format_micro("0") == "0.000000"
    title = load_fixture("strings")["strings"]["listing_title"]
    assert any(title in step.expectation for step in load_act1_steps())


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

"""Rendering tests across every fixture state of the demo control page."""

from __future__ import annotations

import html
import re

import pytest

from scenarios.control.catalog import ATTACK_ORDER, ATTACK_SPECS
from scenarios.control.fixture_port import InMemoryControlPort
from tests.scenarios.control.conftest import make_client

pytestmark = [pytest.mark.unit]


def test_renders_controls_on_initial_state() -> None:
    """Default ON state shows ON banner, clock epoch 0, forward-only notice, 6 attacks, journal notice."""
    client, _ = make_client("on")
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text

    assert "DEMO CONTROLS: ON" in body
    assert 'data-controls-state="on"' in body
    assert "Epoch 0" in body
    assert "Forward only:" in body
    assert "no way to move the demo clock backwards" in body
    assert "Drop next acknowledgement once" in body
    assert "UNKNOWN" in body
    assert "Fence first client &amp; export" in body
    assert "exits by itself" in body
    assert "Each use is also recorded in the ledger's journal" in body
    assert "No demo controls have been run yet in this session." in body

    unescaped_body = html.unescape(body)
    for attack_id in ATTACK_ORDER:
        spec = ATTACK_SPECS[attack_id]
        assert f'data-attack-id="{attack_id}"' in body
        assert 'data-attack-status="not_run"' in body
        assert spec.code in body
        assert spec.title in body
        assert spec.plain_description in unescaped_body
        assert f"Run {spec.code}" in body
        assert "NOT RUN" in body


def test_renders_controls_off_distinct_state_with_disabled_controls() -> None:
    """Controls OFF state renders a distinct OFF banner and disables every action button."""
    client, _ = make_client("off")
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text

    assert "DEMO CONTROLS: OFF" in body
    assert "DEMO CONTROLS: ON" not in body
    assert 'data-controls-state="off"' in body
    assert "404" in body

    buttons = re.findall(r"<button\b[^>]*>", body)
    assert len(buttons) == 14  # 6 clock + 1 fault + 1 exit drill + 6 red-team attacks
    for button_tag in buttons:
        assert "disabled" in button_tag, f"Expected button to be disabled when OFF: {button_tag}"


@pytest.mark.parametrize("attack_id", ATTACK_ORDER)
@pytest.mark.parametrize("target_status", ("not_run", "passed", "failed"))
def test_renders_each_attack_not_run_passed_and_failed(attack_id: str, target_status: str) -> None:
    """Every one of the six attacks renders cleanly in not_run, passed, and failed states."""
    port = InMemoryControlPort(
        controls_enabled=True,
        attack_outcomes={attack_id: target_status},  # type: ignore[dict-item]
    )
    if target_status in {"passed", "failed"}:
        port.run_attack(attack_id)  # type: ignore[arg-type]

    client, _ = make_client(port=port)
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text

    expected_card_marker = f'data-attack-id="{attack_id}"'
    assert expected_card_marker in body
    assert f'data-attack-status="{target_status}"' in body

    spec = ATTACK_SPECS[attack_id]
    assert spec.expected_outcome in body
    if target_status == "not_run":
        assert "Not run yet in this session." in body
    elif target_status == "passed":
        assert "Result: PASS" in body
        assert "Observed outcome" in body
    else:
        assert "Result: FAIL" in body
        assert "UNEXPECTED ALLOW" in body
        assert "signer-call counter incremented from 1 to 2" in body


def test_renders_all_passed_and_mixed_attack_fixtures() -> None:
    """All-passed and mixed-attack fixture presets show expected counts of badges and journal entries."""
    client_all, _ = make_client("all_passed")
    resp_all = client_all.get("/")
    assert resp_all.status_code == 200
    assert resp_all.text.count('data-attack-status="passed"') == 6
    assert "6 entry(ies)" in resp_all.text

    client_mixed, _ = make_client("mixed_attacks")
    resp_mixed = client_mixed.get("/")
    assert resp_mixed.status_code == 200
    assert resp_mixed.text.count('data-attack-status="passed"') == 3
    assert resp_mixed.text.count('data-attack-status="failed"') == 2
    assert resp_mixed.text.count('data-attack-status="not_run"') == 1


def test_renders_exit_drill_done_state() -> None:
    """Exit drill completed state renders fenced/exported status, bundle digest, and self-exit note."""
    client, _ = make_client("drill_done")
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text

    assert 'data-drill-status="fenced_exported"' in body
    assert "FENCED &amp; EXPORTED" in body
    assert "Yes (exited by itself)" in body
    assert "s512:7e4b2c9a10f8d3e6" in body
    assert "B6" in body
    assert "EXIT_DRILL_FENCE_EXPORT" in body
    assert "ledger:demo-0001" in body


def test_partials_board_and_healthz_and_docs_disabled() -> None:
    """Health check and htmx partial return 200; FastAPI docs routes are strictly disabled."""
    client, _ = make_client("on")
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "demo-control"}

    partial = client.get("/partials/board")
    assert partial.status_code == 200
    assert 'id="control-board"' in partial.text
    assert "<!doctype html>" not in partial.text.lower()

    for doc_route in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(doc_route).status_code == 404

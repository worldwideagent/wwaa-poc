"""Every inspector page renders validated data with independent derived labels."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest
from conftest import EVENT_ID, HOSTILE_TEXT, HTML_PAGE_PATHS, PAGE_PATHS, FakeLedger, FakeNode, ProtocolState
from fastapi.testclient import TestClient
from wwaa_services.inspector import create_app
from wwaa_services.ledger_node.contract import JournalEntryView, LedgerJournalPageResponse


@pytest.mark.unit
@pytest.mark.parametrize("path", PAGE_PATHS)
def test_every_page_renders(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert response.content
    if path in HTML_PAGE_PATHS:
        # Narrow screens stack the cells. Each value still needs its column heading.
        for table in re.findall(r"<table>(.*?)</table>", response.text, re.S):
            headers = re.findall(r"<th>(.*?)</th>", table, re.S)
            for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
                if "<td" in row and "colspan=" not in row:
                    assert re.findall(r'data-label="([^"]+)"', row) == headers


@pytest.mark.unit
def test_honest_chain_and_test_credit_labels(client: TestClient, protocol_state: ProtocolState) -> None:
    text = client.get("/").text
    assert "local, permissioned chain: one operator, one machine" in text
    assert "valueless test credit" in text
    assert "test-128f" in text
    assert "Working concept by the specification's publisher" in text
    assert protocol_state.genesis.digest_text in text
    assert protocol_state.anchors.validator_set_digest in text
    assert "recomputed by the inspector from the genesis file it loaded" in text


@pytest.mark.unit
def test_sum_zero_badge_turns_red_on_planted_unbalanced_row(
    client: TestClient,
    ledger: FakeLedger,
) -> None:
    entry = ledger.entries()[0].model_dump(mode="json")
    transaction = dict(entry["transaction"])
    postings = [dict(posting) for posting in transaction["postings"]]
    postings[0]["amount"] = "10000001"
    transaction["postings"] = postings
    entry["transaction"] = transaction
    ledger.journal_override = LedgerJournalPageResponse.model_construct(
        entries=[JournalEntryView.model_construct(**entry)],
        next_after_seq=None,
        has_more=False,
        sum_zero_verified=True,
    )
    response = client.get("/ledger/accounts")
    assert response.status_code == 200
    assert "SUM TO ZERO · FAIL" in response.text
    assert 'id="sum-zero" class="badge large bad"' in response.text


@pytest.mark.unit
def test_fee_split_comes_from_named_transaction_postings(client: TestClient) -> None:
    response = client.get(f"/royalty/{EVENT_ID}")
    assert response.status_code == 200
    assert "spendable:publisher" in response.text
    assert "9.800000" in response.text
    assert "0.140000" in response.text
    assert "0.033600" in response.text
    assert "0.022400" in response.text
    assert "0.004000" in response.text
    assert "POSTINGS BALANCE · PASS" in response.text


@pytest.mark.unit
def test_unknown_fee_event_does_not_invent_an_allocation(client: TestClient) -> None:
    response = client.get("/royalty/not-present")
    assert response.status_code == 200
    assert "No fee allocation is inferred" in response.text


@pytest.mark.unit
def test_incomplete_fee_scan_fails_closed(client: TestClient, ledger: FakeLedger) -> None:
    ledger.journal_override = ledger.get_ledger_journal().model_copy(
        update={"has_more": True, "next_after_seq": "0"}
    )
    response = client.get(f"/royalty/{EVENT_ID}")
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")


@pytest.mark.unit
def test_flow_counters_and_mismatch_are_visible(client: TestClient, node: FakeNode) -> None:
    response = client.get("/flow/node-a")
    assert "COUNTERS AGREE" in response.text
    assert "Signer invoked: yes" in response.text
    assert "Signer invoked: no" in response.text
    assert "ACTION_NOT_IN_MANDATE" in response.text
    node.flow = node.flow.model_copy(update={"signer_accept_count": "2"})
    mismatch = client.get("/flow/node-a")
    assert "MISMATCH · ALLOW decisions and signer connections differ" in mismatch.text
    assert 'id="counter-check" class="badge large bad"' in mismatch.text


@pytest.mark.unit
def test_spine_status_bom_and_captured_text_labels(client: TestClient) -> None:
    response = client.get("/spine/node-a")
    assert response.status_code == 200
    assert "CAPTURED" in response.text
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in response.text
    assert "unverified application data" in response.text
    assert "mesh:unverified" in response.text


@pytest.mark.unit
def test_unknown_future_status_is_rendered_as_its_raw_name(
    client: TestClient,
    node: FakeNode,
) -> None:
    node.spine.revisions[0] = node.spine.revisions[0].model_copy(
        update={"status": "GENESIS_SEEDED"}
    )
    response = client.get("/spine/node-a")
    assert response.status_code == 200
    assert "GENESIS_SEEDED" in response.text


@pytest.mark.unit
def test_application_terms_body_is_escaped_truncated_and_inert(client: TestClient) -> None:
    response = client.get("/imports/bundle-1")
    assert response.status_code == 200
    assert HOSTILE_TEXT not in response.text
    assert "&lt;script&gt;" in response.text
    assert "onerror=alert(1)" in response.text
    assert "unverified application data" in response.text
    assert "hx-disable" in response.text


@pytest.mark.unit
@pytest.mark.parametrize("path", HTML_PAGE_PATHS)
def test_enabled_hooks_banner_appears_on_every_html_view(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert "DEMO HOOKS ENABLED" in response.text


@pytest.mark.unit
def test_memory_effects_and_hook_log_render(client: TestClient) -> None:
    effects = client.get("/effects")
    assert "active_state.summary" in effects.text
    assert "spendable:acct-a" in effects.text
    hooks = client.get("/hooks")
    assert "drop_ack_once" in hooks.text
    assert "governed test" in hooks.text


@pytest.mark.unit
def test_hook_partial_tracks_genesis_and_node_flags(
    client: TestClient,
    protocol_state: ProtocolState,
    ledger: FakeLedger,
    node: FakeNode,
) -> None:
    assert "DEMO HOOKS ENABLED" in client.get("/partials/head").text
    node.hooks = node.hooks.model_copy(update={"hooks_enabled": False})
    assert "DEMO HOOKS ENABLED" in client.get("/partials/head").text
    disabled_anchors = replace(protocol_state.anchors, demo_hooks_enabled=False)
    app = create_app(ledger, {"node-a": node}, anchors=disabled_anchors)
    with TestClient(app) as disabled_client:
        partial = disabled_client.get("/partials/head")
    assert "DEMO HOOKS ENABLED" not in partial.text
    assert "DEMO-HOOK STATE INDETERMINATE" not in partial.text
    assert "latest checkpoint" in partial.text

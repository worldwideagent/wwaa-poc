"""Round 5 (Ruling 17 & Rules 4/15) tests for node-supplied display strings and HTML amount markers.

Verifies:
(a) Every element with `data-wwaa-amount` on every page showing amounts carries a
    `data-wwaa-node-route` present in the committed Local Agent API OpenAPI snapshot
    and a `data-wwaa-node-pointer` (RFC 6901) that resolves in the stub node's live
    response for that route to the exact attribute string and element text.
(b) No text on any rendered page looks like a KNC amount (`\\d+\\.\\d{6}` optionally
    followed by `KNC`) outside an element carrying `data-wwaa-amount`.
(c) No amount-formatting or amount-arithmetic helper or template filter remains in
    `apps/turnover_oracle/`.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from turnover_oracle.app import PACKAGE_DIR, TEMPLATES_DIR, create_app
from turnover_oracle.fixtures import FixtureStateName, InMemoryPublisherPort
from turnover_oracle.sdk_port import SdkPublisherDataPort
from wwaa_app_sdk import load_openapi_snapshot

from tests.stubnode import PUBLISHER_PERSONA, StubNode, act1

AMOUNT_LIKE_RE = re.compile(r"\b\d+\.\d{6}(?:\s+KNC)?\b")
FORBIDDEN_AMOUNT_HELPER_NAMES = frozenset(
    {
        "format_micro_knc",
        "format_knc_display",
        "format_knc",
        "format_amount",
        "format_money",
        "parse_amount",
        "parse_knc",
    }
)
FORBIDDEN_TEMPLATE_FILTERS = frozenset({"knc", "knc_display", "amount", "money", "format_knc"})

ALL_FIXTURE_STATES: tuple[FixtureStateName, ...] = (
    "unpublished",
    "published_idle",
    "pending_consultation",
    "settled_act2",
    "hostile_input",
    "failed_invariant",
    "lost_ack_unknown",
)


@dataclass
class MarkedAmount:
    tag: str
    display: str
    node_route: str
    node_pointer: str
    text: str = ""


class _AmountHtmlParser(HTMLParser):
    """Collects marked amount elements and all unmarked text nodes outside them."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.markers: list[MarkedAmount] = []
        self.unmarked_chunks: list[str] = []
        self._active_marker: MarkedAmount | None = None
        self._active_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if self._active_marker is not None:
            self._active_depth += 1
        elif "data-wwaa-amount" in attr_map:
            marker = MarkedAmount(
                tag=tag.lower(),
                display=attr_map["data-wwaa-amount"],
                node_route=attr_map.get("data-wwaa-node-route", ""),
                node_pointer=attr_map.get("data-wwaa-node-pointer", ""),
            )
            self.markers.append(marker)
            self._active_marker = marker
            self._active_depth = 1

    def handle_endtag(self, tag: str) -> None:
        del tag
        if self._active_marker is not None:
            self._active_depth -= 1
            if self._active_depth <= 0:
                self._active_marker = None
                self._active_depth = 0

    def handle_data(self, data: str) -> None:
        if self._active_marker is not None:
            self._active_marker.text += data
        else:
            self.unmarked_chunks.append(data)


def _parse_html_amounts(html_text: str) -> tuple[list[MarkedAmount], str]:
    parser = _AmountHtmlParser()
    parser.feed(html_text)
    parser.close()
    return parser.markers, " ".join(parser.unmarked_chunks)


def _route_exists_in_snapshot(snapshot: dict[str, Any], route_str: str) -> bool:
    parts = route_str.strip().split(" ", 1)
    if len(parts) != 2:
        return False
    method, concrete_path = parts[0].lower(), parts[1].split("?", 1)[0]
    for template, operations in (snapshot.get("paths") or {}).items():
        if method not in operations:
            continue
        pattern = "^" + re.sub(r"\{[^/]+\}", "[^/]+", template) + "$"
        if re.match(pattern, concrete_path):
            return True
    return False


def _resolve_json_pointer(document: Any, pointer: str) -> Any:
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise AssertionError(f"JSON pointer must start with '/': {pointer!r}")
    current = document
    for raw_token in pointer[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list):
            idx = int(token)
            current = current[idx]
        else:
            raise AssertionError(f"Pointer segment {token!r} not found in {pointer!r}")
    return current


def _fetch_stub_json(stub: StubNode, route_str: str) -> Any:
    method, path = route_str.strip().split(" ", 1)
    with httpx.Client(
        base_url="http://maya-node:7100",
        headers={"Authorization": f"Bearer {stub.token}"},
        transport=stub.transport(),
    ) as client:
        resp = client.request(method, path)
    assert resp.status_code == 200, f"Stub returned {resp.status_code} for {route_str}: {resp.text}"
    return resp.json()


def _build_settled_publisher_stub_r5() -> StubNode:
    """Build a StubNode(persona=PUBLISHER_PERSONA) seeded with valid Ruling 17 _display twins."""
    stub = StubNode(persona=PUBLISHER_PERSONA, simulate_lost_ack=True)
    stub._watermark = "72"
    policy = act1.act2_royalty_policy()
    allocation = act1.act2_allocation()
    stub.register_royalty_policy(policy)
    stub.register_allocation(allocation)

    bom_digest = policy["bom_revision_digest"]
    royalty_digest = policy["royalty_policy_digest"]
    alloc_digest = allocation["allocation_digest"]
    receipt_digest = allocation["use_receipt_digest"]
    term_cid = act1.fixture_digest(0x82)

    stub._balances = [
        {
            "account_ref": f"spendable:{act1.ACT1_MAYA_ACCOUNT}",
            "kind": "spendable",
            "asset_id": act1.FIXTURE_ASSET_ID,
            "exponent": act1.FIXTURE_ASSET_EXPONENT,
            "booked": "7000000",
            "booked_display": act1.format_stub_display("7000000"),
            "ref_epoch": "72",
            "live": "7000000",
            "live_display": act1.format_stub_display("7000000"),
        },
        {
            "account_ref": "commons:reserve",
            "kind": "commons",
            "asset_id": act1.FIXTURE_ASSET_ID,
            "exponent": act1.FIXTURE_ASSET_EXPONENT,
            "booked": "62350",
            "booked_display": act1.format_stub_display("62350"),
            "ref_epoch": "72",
            "live": "62350",
            "live_display": act1.format_stub_display("62350"),
        },
    ]
    stub._boms[bom_digest] = {
        "bom_revision_digest": bom_digest,
        "tenant": act1.ACT1_MAYA_ACCOUNT,
        "bom_id": "bom-pub-v1",
        "bom_revision": "1",
        "supersedes_manifest_digest": None,
        "artifact": {
            "kind": "PROCEDURE",
            "object_id": "proc-pub-v1",
            "revision_id": "rev-1",
            "digest": term_cid,
        },
        "observer_policy_digest": act1.ACT1_OBSERVER_POLICY_DIGEST,
        "evidence_graph_root": act1.ACT1_EVIDENCE_GRAPH_ROOT,
        "evidence_as_of_position": "1",
        "evidence_at": "72",
        "limits": {
            "max_depth": "1",
            "max_nodes": "2",
            "max_edges": "2",
            "cycle_rule": "REJECT",
        },
        "dependencies": [
            {
                "ordinal": "0",
                "ref": {
                    "issuer": "acct-upstream-1",
                    "revision_id": "rev-up-1",
                    "digest": act1.fixture_digest(0x91),
                },
                "edge_type": "DERIVED_FROM",
                "materiality": "ESSENTIAL",
                "rights": {"grant_digest": None, "license_digest": None, "actions": ["CONSULT_EXECUTE"]},
                "royalty": {"royalty_policy_digest": royalty_digest, "obligation_id": "obl-up-1"},
            },
            {
                "ordinal": "1",
                "ref": {
                    "issuer": "acct-upstream-2",
                    "revision_id": "rev-up-2",
                    "digest": act1.fixture_digest(0x92),
                },
                "edge_type": "DERIVED_FROM",
                "materiality": "ESSENTIAL",
                "rights": {"grant_digest": None, "license_digest": None, "actions": ["CONSULT_EXECUTE"]},
                "royalty": {"royalty_policy_digest": royalty_digest, "obligation_id": "obl-up-2"},
            },
        ],
        "unknown_dependencies": [],
        "revoked_dependencies": [],
        "completeness_label": "COMPLETE_FOR_DECLARED_CLOSURE",
        "royalty_policy_digest": royalty_digest,
        "use_receipt_digests": [receipt_digest],
    }
    stub._terms[term_cid] = {
        "term_cid": term_cid,
        "hash_suite": "shake256-512",
        "protocol_terms": act1.pinned_protocol_terms_view(
            {
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "price": "10000000",
                "fees": [],
                "holds": [],
                "completion_predicate_digest": bom_digest,
                "dispute_policy_digest": act1.ACT1_DISPUTE_POLICY,
                "rights_dependencies": [],
                "observation_slots": ["slot:eval_v1"],
                "bond_ref": None,
            }
        ),
        "app_terms": {
            "app_schema_cid": act1.ACT1_APP_SCHEMA_CID,
            "body": {
                "module_title": "SmartTurnover & Acoustic/HVAC Invariant Verifier v1",
                "module_address": "wwap://maya/turnover-verifier-v1",
                "predicate_version": "1.0.0",
            },
        },
        "all_in_total": {
            "asset_id": act1.FIXTURE_ASSET_ID,
            "exponent": act1.FIXTURE_ASSET_EXPONENT,
            "amount": "10000000",
            "amount_display": act1.format_stub_display("10000000"),
        },
        "hold_previews": [],
        "signed": True,
    }
    stub._operations["op-pub-maya-1"] = {
        "operation_id": "op-pub-maya-1",
        "original_operation_id": "op-pub-maya-1",
        "proposal_id": "prop-pub-1",
        "action_kind": "PUBLISH",
        "decision": "ALLOW",
        "sub_state": None,
        "reason_codes": [],
        "stage": "CONFIRMED",
        "action_intent_digest": act1.fixture_digest(0x88),
        "term_cid": term_cid,
        "exposure": [],
        "receipts": [],
        "approval": None,
        "signer_invoked": True,
        "reconciled": False,
        "bom_revision_digest": bom_digest,
        "next_poll_ms": None,
    }
    stub._operations["op-attest-maya-1"] = {
        "operation_id": "op-attest-maya-1",
        "original_operation_id": "op-attest-maya-1",
        "proposal_id": "prop-attest-1",
        "action_kind": "ATTEST",
        "decision": "ALLOW",
        "sub_state": None,
        "reason_codes": [],
        "stage": "SETTLED",
        "action_intent_digest": act1.fixture_digest(0x89),
        "term_cid": term_cid,
        "exposure": [],
        "receipts": [
            {
                "receipt_digest": receipt_digest,
                "accepted_contract_digest": term_cid,
                "allocation_digest": alloc_digest,
                "status": "ACCEPTED",
                "finality_basis": act1.ACT1_FINALITY_BASIS,
                "checkpoint_seq": "4",
            }
        ],
        "approval": None,
        "signer_invoked": True,
        "reconciled": False,
        "bom_revision_digest": bom_digest,
        "next_poll_ms": None,
    }
    return stub


def _make_stub(scenario: str) -> StubNode:
    if scenario == "default_publisher_act1":
        return StubNode(persona=PUBLISHER_PERSONA, simulate_lost_ack=True)
    if scenario == "default_payer_act1":
        return StubNode(simulate_lost_ack=True)
    if scenario == "seeded_act2_settled":
        return _build_settled_publisher_stub_r5()
    raise ValueError(f"Unknown scenario: {scenario}")


EXPECTED_STUB_MARKER_COUNTS: dict[str, int] = {
    "default_publisher_act1": 3,
    "default_payer_act1": 3,
    "seeded_act2_settled": 17,
}


@pytest.mark.boundary
@pytest.mark.apps
@pytest.mark.parametrize("scenario", ["default_publisher_act1", "default_payer_act1", "seeded_act2_settled"])
@pytest.mark.parametrize("page_path", ["/", "/partials/live"])
def test_every_marked_amount_resolves_verbatim_in_stub_response(
    scenario: str,
    page_path: str,
) -> None:
    snapshot = load_openapi_snapshot()
    stub = _make_stub(scenario)
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        client = TestClient(create_app(port, start_handler_loop=False))
        resp = client.get(page_path)
        assert resp.status_code == 200

        markers, unmarked_text = _parse_html_amounts(resp.text)
        assert len(markers) == EXPECTED_STUB_MARKER_COUNTS[scenario], (
            f"{page_path} ({scenario}) rendered {len(markers)} markers, "
            f"expected {EXPECTED_STUB_MARKER_COUNTS[scenario]}"
        )

        cached_docs: dict[str, Any] = {}
        for marker in markers:
            assert marker.node_route, f"Missing data-wwaa-node-route on {marker}"
            assert marker.node_pointer, f"Missing data-wwaa-node-pointer on {marker}"
            assert _route_exists_in_snapshot(snapshot, marker.node_route), (
                f"Route {marker.node_route!r} not found in committed OpenAPI snapshot"
            )
            if marker.node_route not in cached_docs:
                cached_docs[marker.node_route] = _fetch_stub_json(stub, marker.node_route)
            resolved = _resolve_json_pointer(cached_docs[marker.node_route], marker.node_pointer)
            assert isinstance(resolved, str), f"Pointer {marker.node_pointer} resolved to non-string: {resolved!r}"
            assert marker.display == resolved, (
                f"Attribute data-wwaa-amount {marker.display!r} != node {resolved!r} "
                f"at {marker.node_route}#{marker.node_pointer}"
            )
            assert marker.text == marker.display, (
                f"Element text {marker.text!r} != data-wwaa-amount {marker.display!r}"
            )

        leaks = AMOUNT_LIKE_RE.findall(unmarked_text)
        assert leaks == [], f"Unmarked amount-like text found on {page_path} ({scenario}): {leaks}"
    finally:
        port.close()


@pytest.mark.boundary
@pytest.mark.apps
@pytest.mark.parametrize("state", ALL_FIXTURE_STATES)
@pytest.mark.parametrize("page_path", ["/", "/partials/live"])
def test_no_unmarked_amount_like_text_in_standalone_states(
    state: FixtureStateName,
    page_path: str,
) -> None:
    port = InMemoryPublisherPort.for_fixture_state(state)
    client = TestClient(create_app(port, start_handler_loop=False))
    resp = client.get(page_path)
    assert resp.status_code == 200

    markers, unmarked_text = _parse_html_amounts(resp.text)
    assert len(markers) >= 1, f"{page_path} ({state}) rendered zero data-wwaa-amount markers"
    for marker in markers:
        assert marker.text == marker.display
        assert marker.node_route.startswith("GET /agent/v1/")
        assert marker.node_pointer.startswith("/")

    leaks = AMOUNT_LIKE_RE.findall(unmarked_text)
    assert leaks == [], f"Unmarked amount-like text on {page_path} ({state}): {leaks}"


@pytest.mark.boundary
@pytest.mark.apps
def test_no_amount_formatting_or_arithmetic_helpers_remain() -> None:
    amount_word_re = re.compile(
        r"(?:amount|knc|micro|fee|price|gross|net|balance|booked|live|payout|earnings)",
        re.IGNORECASE,
    )
    for py_file in sorted(PACKAGE_DIR.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.name not in FORBIDDEN_AMOUNT_HELPER_NAMES, (
                    f"Amount formatting helper {node.name!r} still exists in {py_file}"
                )
            elif isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
            ):
                operand_names: list[str] = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name):
                        operand_names.append(sub.id)
                    elif isinstance(sub, ast.Attribute):
                        operand_names.append(sub.attr)
                if any(amount_word_re.search(name) for name in operand_names):
                    raise AssertionError(
                        f"Amount arithmetic detected in {py_file}:{node.lineno} ({operand_names})"
                    )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"sum", "int", "float", "Decimal"}:
                    arg_names = [
                        sub.id if isinstance(sub, ast.Name) else sub.attr
                        for arg in node.args
                        for sub in ast.walk(arg)
                        if isinstance(sub, (ast.Name, ast.Attribute))
                    ]
                    if any(amount_word_re.search(name) for name in arg_names):
                        raise AssertionError(
                            f"Amount conversion/summing {node.func.id}() detected in "
                            f"{py_file}:{node.lineno} ({arg_names})"
                        )

    app = create_app(InMemoryPublisherPort.for_fixture_state("unpublished"), start_handler_loop=False)
    for filter_name in FORBIDDEN_TEMPLATE_FILTERS:
        assert filter_name not in app.state.jinja_env.filters, (
            f"Amount template filter {filter_name!r} is still registered on Jinja2 env"
        )

    filter_re = re.compile(r"\|\s*(knc_display|knc|format_knc|format_amount)\b")
    for tpl_path in sorted(TEMPLATES_DIR.rglob("*.html")):
        content = tpl_path.read_text(encoding="utf-8")
        assert not filter_re.search(content), (
            f"Template {tpl_path.name} still applies an amount formatting filter"
        )

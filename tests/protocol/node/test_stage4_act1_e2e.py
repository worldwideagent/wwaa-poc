"""Stage 4 tests: full Act 1 sequence end-to-end with golden numbers, reconcile, sealed delivery, and 128s slow check."""

from __future__ import annotations

import base64
import copy
import json
import logging
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.agent_node.store.schema import NODE_SCHEMA_SQL

from tests.protocol.node.conftest import (
    REPO_ROOT,
    LocalApiError,
    NodeTestCluster,
    SessionCryptoCluster,
)
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_SEALED_PLAINTEXT,
)

GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "contract" / "golden_numbers.json"


def _load_golden_act1() -> dict[str, Any]:
    return dict(json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))["act1"])


def _live_by_kind(balances: list[Any], kind: str) -> int:
    return sum(int(entry.live) for entry in balances if entry.kind == kind)


# Digests, keys, nonces, signatures and ciphertexts are stored as long runs of hex digits. They are
# random, so sooner or later one of them spells any six-digit code.
_HEX_RUN = re.compile(r"[0-9a-f]{16,}|[0-9A-F]{16,}")
_BASE64_RUN = re.compile(r"[0-9A-Za-z+/_-]{8,}")


def _holds_plaintext(value: Any, needle: str) -> bool:
    """Say whether a stored value or a log holds ``needle`` where it could be read.

    JSON is searched field by field, and what looks like base64 is decoded, wherever it stands in the
    text. A word in front of it can belong to the same alphabet, so all four alignments are tried. Of
    a long hex run the bytes it encodes are searched, not its digits. A longer number that contains
    the digits is another number.
    """
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            value = value.decode("latin-1")  # Keeps every byte, so the search below sees its text.
    if isinstance(value, dict):
        return any(_holds_plaintext(part, needle) for item in value.items() for part in item)
    if isinstance(value, (list, tuple)):
        return any(_holds_plaintext(part, needle) for part in value)
    if not isinstance(value, str):
        return str(value) == needle
    if value[:1] in ("{", "[", '"'):
        try:
            return _holds_plaintext(json.loads(value), needle)
        except ValueError:
            pass  # Not JSON after all: search it as text.
    without_hex = _HEX_RUN.sub(" ", value)
    for run in _BASE64_RUN.findall(without_hex):
        run = run.replace("+", "-").replace("/", "_")
        for start in range(4):
            part = run[start:]
            part = part[:-1] if len(part) % 4 == 1 else part  # One character alone encodes nothing.
            if _holds_plaintext(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)), needle):
                return True
    for run in _HEX_RUN.findall(value):
        for start in (0, 1):  # A digit in front of the run shifts the bytes by half a byte.
            if needle.encode() in bytes.fromhex(run[start : start + (len(run) - start) // 2 * 2]):
                return True
    return re.search(rf"(?<!\d){re.escape(needle)}(?!\d)", without_hex) is not None


def _leaks_in_store(db_path: Path, needle: str) -> list[str]:
    """Name every table and column of a node's SQLite DB that holds ``needle`` in a readable place."""
    with closing(sqlite3.connect(str(db_path))) as conn:
        tables = [name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        found = set()
        for table in tables:
            rows = conn.execute(f"SELECT * FROM {table}")  # noqa: S608
            columns = [column[0] for column in rows.description]
            for row in rows:
                found |= {f"{table}.{name}" for name, cell in zip(columns, row, strict=True)
                          if _holds_plaintext(cell, needle)}
        return sorted(found)


_CODE = str(ACT1_SEALED_PLAINTEXT["access_code"])
_LEAKED = json.dumps(ACT1_SEALED_PLAINTEXT)
_CHANCE = "s512:" + "ab" * 29 + _CODE + "cd" * 32


@pytest.mark.parametrize(
    ("column", "cell", "leaks"),
    [
        ("payload_json", _LEAKED, True),
        ("payload_json", json.dumps({"digest": _CHANCE, "response": _LEAKED}), True),
        ("payload_json", _LEAKED.encode(), True),
        ("payload_json", b"\xff\x00" + _LEAKED.encode(), True),
        ("payload_json", _LEAKED.encode().hex(), True),
        ("payload_json", base64.b64encode(_LEAKED.encode()).decode(), True),
        ("payload_json", f"sent {base64.urlsafe_b64encode(_LEAKED.encode()).decode().rstrip('=')} today", True),
        ("payload_json", f"a{_LEAKED.encode().hex()}", True),
        ("payload_json", _LEAKED.encode().hex().upper(), True),
        ("payload_json", b"\xff\x00" + base64.b64encode(_LEAKED.encode()), True),
        ("payload_json", f"/v1/open/{base64.b64encode(_LEAKED.encode()).decode()}", True),
        ("event_id", f"op-{base64.urlsafe_b64encode(_LEAKED.encode()).decode()}", True),
        ("event_id", f"sealed_{base64.urlsafe_b64encode(_LEAKED.encode()).decode()}", True),
        ("payload_json", b"\xff\x00" + _CHANCE.encode(), False),
        ("payload_json", json.dumps({"code": int(_CODE)}), True),
        ("term_cid", f"{_CHANCE} opened with {_CODE}", True),
        ("event_id", f"op-{_CODE}", True),
        ("seq", int(_CODE), True),
        ("payload_json", json.dumps({"digest": _CHANCE, "sig": "0f" * 8000 + _CODE}), False),
        ("payload_json", json.dumps({"ciphertext": _CHANCE[5:]}).encode(), False),
        ("term_cid", _CHANCE, False),
        ("deadline", f"17{_CODE}00", False),
    ],
)
def test_leak_search_finds_planted_plaintext_and_no_chance_digits(
    tmp_path: Path, column: str, cell: Any, leaks: bool
) -> None:
    """One event row in the node's own schema: readable plaintext is a leak, random digits are not."""
    row = {"event_id": "ev-1", "kind": "sealed.opened", "verification_json": "{}", "payload_json": "{}", column: cell}
    path = tmp_path / "node.sqlite3"
    with closing(sqlite3.connect(str(path))) as conn, conn:
        conn.executescript(NODE_SCHEMA_SQL)
        conn.execute(
            f"INSERT INTO events ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",  # noqa: S608
            tuple(row.values()),
        )
    found = _leaks_in_store(path, _CODE)
    # SQLite repeats the highest ``seq`` in a table of its own, so that case is found twice.
    assert f"events.{column}" in found if leaks else found == []
    line = f"INFO sealed: {cell.decode(errors='replace') if isinstance(cell, bytes) else cell} done"
    if column in ("term_cid", "event_id", "deadline"):
        assert _holds_plaintext(line, _CODE) is leaks


def test_stage4_act1_end_to_end_golden_numbers_and_reconcile(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Execute the full Act 1 story via Local Agent API only and verify all golden numbers."""
    golden = _load_golden_act1()
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=True,
        defer_settle_checkpoint=True,  # Batches +72h settle & +96h release into Block 2 (ACT1_BLOCK_BUDGET=2).
    )
    caplog.set_level(logging.DEBUG)
    try:
        cluster.ensure_alex_provider_mandate()
        initial_cp_seq = int(cluster.ledger_backend.get_latest_checkpoint().body["sequence"])
        initial_cold_sigs = cluster.cold_root_signatures("sam")

        # 1. Sam requests Act 1 mandate M1 -> owner console approves with real cold-root 128s sig.
        mandate_req = cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.DISCOVER,
                    ActionKind.QUOTE_ACCEPT,
                    ActionKind.PAY_HOLD,
                    ActionKind.OBSERVE,
                ],
                recipient_rules=["alex"],
                purpose_rules=[
                    "openstay:discover",
                    "openstay:quote",
                    "openstay:book",
                    "openstay:checkin_code",
                    "openstay:checkout",
                ],
                data_scope=[
                    "openstay:region_coarse",
                    "openstay:terms_summary",
                ],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
                fee_limits=[],
                window_epochs="168",
                expires_at="168",
            ),
            idempotency_key="act1-mandate-m1",
        )
        assert mandate_req.decision == Decision.INDETERMINATE.value
        assert mandate_req.sub_state == SubState.NEEDS_APPROVAL.value
        assert mandate_req.approval.kind == "MANDATE_ISSUE"

        cluster.approve_on_console(cluster.sam, mandate_req.approval.approval_request_digest)
        assert (
            cluster.sam.app_client.get_approval(mandate_req.approval.approval_request_digest).status
            == "APPROVED"
        )
        assert cluster.cold_root_signatures("sam") - initial_cold_sigs == 1
        # Ruling 18: registering Sam's cold-root mandate seals 1 checkpoint before economic blocks begin.
        after_mandate_cp_seq = int(cluster.ledger_backend.get_latest_checkpoint().body["sequence"])
        assert after_mandate_cp_seq - initial_cp_seq == 1

        sam_principal = cluster.sam.app_client.get_principal()
        assert len(sam_principal.mandates) == 1
        mandate = sam_principal.mandates[0]
        assert mandate.expires_at == "168"
        assert ActionKind.OBSERVE in mandate.allowed_actions
        assert ActionKind.AI_TRAINING not in mandate.allowed_actions

        initial_sam_spendable = _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
        initial_alex_liens = _live_by_kind(cluster.alex.app_client.get_balances().balances, "lien")
        assert initial_alex_liens == 0

        # 2. Alex registers app schema and pins Act 1 terms -> verify exact integer carry previews.
        schema = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key="act1-alex-schema",
        )
        app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
        app_terms["app_schema_cid"] = schema.app_schema_cid
        proto_terms = cluster.alex.app_client.registered_act1_terms()
        proto_terms["bond_ref"] = None
        proto_terms["holds"][0]["default_action"] = "settle"
        proto_terms["holds"][0]["settle_slot"] = "openstay:checkout_v1"
        proto_terms["holds"][1]["default_action"] = "release"
        proto_terms["holds"][1]["claim_window_epochs"] = "24"
        pinned = cluster.alex.app_client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput.model_validate(proto_terms),
                app_terms=AppTermsObject.model_validate(app_terms),
            ),
            idempotency_key="act1-alex-terms",
        )
        assert pinned.signed is True
        if cluster.genesis.initial_bond_terms:
            assert pinned.protocol_terms.bond_ref == next(iter(cluster.genesis.initial_bond_terms))
        assert pinned.protocol_terms.holds[0].default_action == "settle"
        assert pinned.protocol_terms.holds[0].settle_slot == "openstay:checkout_v1"
        assert pinned.protocol_terms.holds[0].claim_window_epochs is None
        assert pinned.protocol_terms.holds[1].default_action == "release"
        assert pinned.protocol_terms.holds[1].claim_window_epochs == "24"
        assert pinned.protocol_terms.holds[1].settle_slot is None
        assert pinned.all_in_total.amount == str(golden["locked_total"])
        assert len(pinned.hold_previews) == 2
        assert pinned.hold_previews[0].principal_amount == str(golden["primary"]["principal"])
        assert pinned.hold_previews[0].carry_amount == str(golden["primary"]["carry"])
        assert pinned.hold_previews[0].locked_amount == str(golden["primary"]["locked"])
        assert pinned.hold_previews[1].principal_amount == str(golden["secondary"]["principal"])
        assert pinned.hold_previews[1].carry_amount == str(golden["secondary"]["carry"])
        assert pinned.hold_previews[1].locked_amount == str(golden["secondary"]["locked"])

        # 3. Discovery & quote exchange across real borders -> captured into Sam's Episodes only.
        pub = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-pub",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="sam",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-pub",
        )
        assert pub.decision is Decision.ALLOW
        quote = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-quote",
                action_kind=ActionKind.QUOTE_OFFER,
                recipient_authority_id="sam",
                purpose="openstay:quote",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-quote",
        )
        assert quote.decision is Decision.ALLOW
        assert cluster.sam.app_client.get_terms(pinned.term_cid).term_cid == pinned.term_cid

        disc = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-disc",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="act1-disc",
        )
        assert disc.decision is Decision.ALLOW
        assert disc.signer_invoked is True

        sam_episodes = cluster.sam.app_client.query_memory(memory_class="EPISODES").revisions
        assert all(rev.status == "CAPTURED" for rev in sam_episodes)
        ep_by_purpose = {rev.purpose: rev.revision_digest for rev in sam_episodes}
        assert "openstay:discover" in ep_by_purpose
        assert "openstay:quote" in ep_by_purpose

        # 4. Sam accepts quote (1 signer call), then arms DROP_ACK_ONCE and submits PAY_HOLD (1 signer call).
        signer_before_accept = int(cluster.sam.signer_stats()["signed_count"])
        accepted = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-accept",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-accept",
        )
        assert accepted.decision is Decision.ALLOW
        assert accepted.signer_invoked is True
        assert int(cluster.sam.signer_stats()["signed_count"]) - signer_before_accept == 1

        cluster.sam.hooks_client.trigger_node_fault(
            NodeFaultRequest(fault="drop_ack_once", active=True),
            idempotency_key="act1-drop-ack",
        )
        paid = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-pay",
        )
        assert paid.stage is Stage.UNKNOWN
        assert paid.decision is Decision.INDETERMINATE
        assert paid.sub_state is SubState.PENDING
        assert ReasonCode.EFFECT_UNKNOWN in paid.reason_codes
        assert paid.signer_invoked is True
        assert int(cluster.sam.signer_stats()["signed_count"]) - signer_before_accept == 2

        # 5. Reconcile UNKNOWN -> CONFIRMED with 0 extra signer calls and EXACTLY 1 booking!
        unknown = cluster.sam.app_client.get_operation(paid.operation_id)
        assert unknown.stage is Stage.UNKNOWN
        assert [item.amount for item in unknown.exposure] == [str(golden["locked_total"])]

        signer_before_reconcile = cluster.sam.engine.signer_accept_count
        delegate_ops_before_rec = int(
            cluster.sam.signer_stats().get("ops", {}).get("SIGN_WWAP_ENVELOPE", 0)
        )
        confirmed = cluster.sam.app_client.reconcile_operation(
            paid.operation_id,
            idempotency_key="act1-reconcile",
        )
        assert confirmed.stage is Stage.CONFIRMED
        assert confirmed.original_operation_id == paid.original_operation_id
        assert confirmed.reconciled is True
        assert cluster.sam.engine.signer_accept_count == signer_before_reconcile
        assert (
            int(cluster.sam.signer_stats().get("ops", {}).get("SIGN_WWAP_ENVELOPE", 0))
            == delegate_ops_before_rec
        )
        matching_ops = [
            op
            for op in cluster.sam.app_client.list_operations(limit=200).operations
            if op.original_operation_id == paid.original_operation_id
        ]
        assert len(matching_ops) == 1

        open_holds = cluster.sam.app_client.list_holds().holds
        assert len(open_holds) == 2
        primary = next(h for h in open_holds if h.principal_amount == str(golden["primary"]["principal"]))
        secondary = next(h for h in open_holds if h.principal_amount == str(golden["secondary"]["principal"]))
        assert primary.state == "OPEN"
        assert primary.locked_amount == str(golden["primary"]["locked"])
        assert primary.carry_amount == str(golden["primary"]["carry"])
        assert secondary.state == "OPEN"
        assert secondary.locked_amount == str(golden["secondary"]["locked"])
        assert secondary.carry_amount == str(golden["secondary"]["carry"])

        sam_principal_locked = cluster.sam.app_client.get_principal()
        locked_budget = next(
            b for b in sam_principal_locked.budgets if b.budget_authority_id == mandate.budget_authority_id
        )
        assert locked_budget.held_amount == str(golden["locked_total"])
        assert locked_budget.remaining_amount == str(600_000_000 - int(golden["locked_total"]))
        assert _live_by_kind(cluster.alex.app_client.get_balances().balances, "lien") == int(
            golden["liens_total"]
        )

        # 6. Sealed delivery (FrodoKEM + ChaCha20-Poly1305) -> opens ONLY on Sam with no-store & zero leak!
        sealed = cluster.alex.app_client.create_sealed(
            SealedCreateRequest(
                recipient_authority_id="sam",
                term_cid=pinned.term_cid,
                valid_not_before="0",
                valid_expires_at="168",
                plaintext=dict(ACT1_SEALED_PLAINTEXT),
            ),
            idempotency_key="act1-sealed",
        )
        assert sealed.decision is Decision.ALLOW
        assert sealed.sealed_id is not None

        opened = cluster.sam.app_client.open_sealed(
            sealed.sealed_id,
            purpose="openstay:checkin_code",
            idempotency_key="act1-open-sealed",
        )
        assert opened.term_cid == pinned.term_cid
        assert opened.plaintext == ACT1_SEALED_PLAINTEXT
        assert cluster.sam.app_client.last_headers is not None
        assert "no-store" in cluster.sam.app_client.last_headers.get("cache-control", "").lower()

        # Wrong node (Alex) cannot open Sam's sealed delivery (404 NOT_FOUND).
        with pytest.raises(LocalApiError) as wrong_open:
            cluster.alex.app_client.open_sealed(
                sealed.sealed_id,
                purpose="openstay:checkin_code",
                idempotency_key="act1-wrong-open",
            )
        assert wrong_open.value.status_code == 404

        # Verify sealed plaintext appears in NO stored DB row (node or SPINE), NO event, NO log!
        for secret_needle in (ACT1_SEALED_PLAINTEXT["access_code"], ACT1_SEALED_PLAINTEXT["note"]):
            for node in (cluster.sam, cluster.alex):
                for db_path in (node.config.db_path, node.config.spine_db_path):
                    assert _leaks_in_store(db_path, secret_needle) == [], f"plaintext leaked to {db_path}!"
            assert not _holds_plaintext(caplog.text, secret_needle), f"plaintext {secret_needle!r} leaked to logs!"

        # 7. +72h co-signed OBSERVE -> primary hold SETTLED with exact golden numbers.
        cluster.advance_clock(72)
        obs_sam = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-obs-sam",
        )
        obs_alex = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-obs-alex",
        )
        assert obs_sam.decision is Decision.ALLOW
        assert obs_alex.decision is Decision.ALLOW
        assert cluster.sam.app_client.get_operation(obs_sam.operation_id).exposure == []

        at_72_holds = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert at_72_holds[primary.hold_id].state == "SETTLED"
        assert at_72_holds[secondary.hold_id].state == "OPEN"

        def told(hold_id: str, state: str) -> list[Any]:
            return [
                ev
                for ev in cluster.sam.app_client.get_events(limit=200).events
                if ev.kind == "hold.updated"
                and ev.payload.get("hold_id") == hold_id
                and ev.payload.get("state") == state
            ]

        # The payout is not in a checkpoint yet. The node names its amounts from the postings, once they are final.
        assert told(primary.hold_id, "SETTLED") == []

        # Verify SPINE-BOM cites both captured Episodes AND Sam's mandate!
        assert confirmed.bom_revision_digest is not None
        bom = cluster.sam.app_client.get_bom(confirmed.bom_revision_digest)
        assert bom.artifact.digest == pinned.term_cid
        dep_digests = {dep.ref.digest for dep in bom.dependencies}
        assert {ep_by_purpose["openstay:discover"], ep_by_purpose["openstay:quote"]} <= dep_digests
        assert mandate.mandate_id in {dep.ref.revision_id for dep in bom.dependencies}

        # 8. +24h (total +96h) -> Ruling 15 gated HOLD_RELEASE draft (never released on a read!) -> exact golden numbers!
        cluster.advance_clock(24)
        rel = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="act1-release-sec",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-release-sec",
        )
        assert rel.decision is Decision.ALLOW
        assert rel.stage is Stage.CONFIRMED
        final_holds = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert final_holds[primary.hold_id].state == "SETTLED"
        assert final_holds[secondary.hold_id].state == "RELEASED"

        (primary_ev,) = told(primary.hold_id, "SETTLED")
        assert primary_ev.payload["payee_amount"] == str(golden["primary"]["payee_amount"])
        assert primary_ev.payload["demurrage"] == str(golden["primary"]["hold_decay"])
        assert primary_ev.payload["rebate"] == str(golden["primary"]["payer_rebate"])
        sec_ev = told(secondary.hold_id, "RELEASED")
        assert sec_ev
        assert sec_ev[-1].payload["demurrage"] == str(golden["secondary"]["hold_decay"])
        assert sec_ev[-1].payload["returned"] == str(golden["secondary"]["payer_returned"])

        # 9. Final budget, receipt.final, live ledger balances (with real Q64.64 demurrage), journal & 2-block budget.
        final_principal = cluster.sam.app_client.get_principal()
        final_budget = next(
            b for b in final_principal.budgets if b.budget_authority_id == mandate.budget_authority_id
        )
        assert final_budget.spent_amount == str(golden["payer_net_cost"])
        assert final_budget.held_amount == "0"
        assert final_budget.unknown_amount == "0"
        assert final_budget.remaining_amount == str(600_000_000 - int(golden["payer_net_cost"]))

        # Verify exact Q64.64 live spendable balance for Sam on the real decaying ledger.
        unheld_at_0 = initial_sam_spendable - int(golden["locked_total"])
        sam_at_72 = value_at(Account(unheld_at_0, 0), 72) + int(golden["primary"]["payer_rebate"])
        expected_sam_at_96 = value_at(Account(sam_at_72, 72), 96) + int(golden["secondary"]["payer_returned"])
        actual_sam_at_96 = _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
        assert actual_sam_at_96 == expected_sam_at_96

        # Alex has 0 remaining liens and received exact 400.00 KNC at t=72 (decayed over 24h to t=96).
        alex_balances = cluster.alex.app_client.get_balances().balances
        assert _live_by_kind(alex_balances, "lien") == 0
        expected_alex_at_96 = value_at(Account(int(golden["primary"]["payee_amount"]), 72), 96)
        assert _live_by_kind(alex_balances, "spendable") == expected_alex_at_96

        receipt_events = [
            ev
            for ev in cluster.sam.app_client.get_events(limit=200).events
            if ev.kind == "receipt.final"
            and ev.payload.get("payer_net_cost") == str(golden["payer_net_cost"])
        ]
        assert receipt_events
        final_op = cluster.sam.app_client.get_operation(receipt_events[-1].operation_id or "")
        assert final_op.bom_revision_digest == bom.bom_revision_digest
        accepted_receipt = next(r for r in final_op.receipts if r.status == "ACCEPTED")
        assert accepted_receipt.accepted_contract_digest == pinned.term_cid
        assert accepted_receipt.checkpoint_seq is not None
        assert receipt_events[-1].payload["bom_revision_digest"] == bom.bom_revision_digest

        # Ledger journal is double-entry sum-zero and economic settlement finalized in 2 blocks (ACT1_BLOCK_BUDGET).
        journal_page = cluster.ledger_backend.get_ledger_journal(limit=200)
        assert journal_page.sum_zero_verified is True
        latest_cp = cluster.ledger_backend.get_latest_checkpoint()
        assert int(latest_cp.body["sequence"]) - after_mandate_cp_seq == 2
        assert cluster.sam.engine.status.verify_latest_checkpoint() is not None

        # Boundary rule 10 / Ruling 15: signer accepts equal ALLOW decisions 1-to-1 on BOTH nodes!
        assert cluster.sam.engine.signer_accept_count == cluster.sam.engine.allow_decision_count
        assert cluster.alex.engine.signer_accept_count == cluster.alex.engine.allow_decision_count
        # Sam ALLOWs: DISCOVER (1), QUOTE_ACCEPT (1), PAY_HOLD (1), OBSERVE (1) = 4.
        # Alex ALLOWs: PUBLISH (1), QUOTE_OFFER (1), DELIVER_SEALED (1), OBSERVE (1), HOLD_RELEASE (1) = 5.
        assert cluster.sam.engine.allow_decision_count == 4
        assert cluster.alex.engine.allow_decision_count == 5
    finally:
        cluster.close()


@pytest.mark.slow
def test_stage4_production_128s_checkpoint_finality(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Slow test: real production-128s SLH-DSA validator quorum finalized & verified by the node."""
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        signing_profile=SigningProfile.PRODUCTION_128S,
        demo_hooks=False,
    )
    try:
        latest = cluster.ledger_backend.get_latest_checkpoint()
        assert latest.signing_profile == "production-128s"
        assert len(latest.signatures) >= int(latest.body["threshold"])
        assert cluster.sam.engine.status.verify_latest_checkpoint() is not None
    finally:
        cluster.close()
